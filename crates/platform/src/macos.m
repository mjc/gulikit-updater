// Thin ownership/IO bridge. Compatibility, protocol validation and update
// policy are Rust-owned.
#import <DiskArbitration/DiskArbitration.h>
#import <Foundation/Foundation.h>
#import <IOKit/IOCFPlugIn.h>
#import <IOKit/IOKitLib.h>
#import <IOKit/usb/IOUSBLib.h>
#import <IOKit/usb/USB.h>
#import <IOUSBHost/IOUSBHost.h>
#import <Security/Security.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

// The pinned build SDK predates this public method. Match the current Apple
// header's NSUInteger ABI and require runtime support before any capture.
#if __MAC_OS_X_VERSION_MAX_ALLOWED < 260000
@interface IOUSBHostObject (GuSurrenderDeclaration)
- (void)destroyWithOptions:(NSUInteger)options;
@end
#endif

static NSDictionary *properties(io_registry_entry_t entry) {
  CFMutableDictionaryRef value = NULL;
  if (IORegistryEntryCreateCFProperties(entry, &value, kCFAllocatorDefault, 0))
    return nil;
  return CFBridgingRelease(value);
}
static uint64_t entry_id(io_registry_entry_t entry) {
  uint64_t value = 0;
  IORegistryEntryGetRegistryEntryID(entry, &value);
  return value;
}
static uint64_t usb_ancestor(io_registry_entry_t entry) {
  IOObjectRetain(entry);
  while (entry) {
    if (IOObjectConformsTo(entry, "IOUSBHostDevice")) {
      uint64_t result = entry_id(entry);
      IOObjectRelease(entry);
      return result;
    }
    io_registry_entry_t parent = 0;
    kern_return_t result =
        IORegistryEntryGetParentEntry(entry, kIOServicePlane, &parent);
    IOObjectRelease(entry);
    entry = result ? 0 : parent;
  }
  return 0;
}
static BOOL bot_profile(NSDictionary *p) {
  return [p[@"bInterfaceClass"] intValue] == 8 &&
         [p[@"bInterfaceSubClass"] intValue] == 6 &&
         [p[@"bInterfaceProtocol"] intValue] == 0x50;
}
static BOOL ascii_eq_ci(const char *a, size_t len, const char *b) {
  size_t blen = strlen(b);
  if (len != blen)
    return NO;
  for (size_t i = 0; i < len; i++) {
    unsigned char ca = (unsigned char)a[i];
    unsigned char cb = (unsigned char)b[i];
    if (ca >= 'A' && ca <= 'Z')
      ca = (unsigned char)(ca - 'A' + 'a');
    if (ca != cb)
      return NO;
  }
  return YES;
}
static BOOL is_ascii_space(unsigned char c) {
  return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' ||
         c == '\v';
}
static NSString *nonempty_string(id value) {
  if (![value isKindOfClass:NSString.class])
    return nil;
  NSString *trimmed = [(NSString *)value
      stringByTrimmingCharactersInSet:[NSCharacterSet
                                          whitespaceAndNewlineCharacterSet]];
  return trimmed.length > 0 ? trimmed : nil;
}
int gu_cached_storage_profile(const char *vendor, const char *product,
                              const char *revision) {
  return vendor && product && revision && !strcmp(vendor, "Gamepad") &&
         !strcmp(product, "Updater") && !strcmp(revision, "1.00");
}
int gu_guli_disk_storage_profile(const char *vendor, const char *product) {
  if (!vendor || !product)
    return 0;
  const char *vs = vendor;
  while (*vs && is_ascii_space((unsigned char)*vs))
    vs++;
  size_t vlen = strlen(vs);
  while (vlen > 0 && is_ascii_space((unsigned char)vs[vlen - 1]))
    vlen--;
  const char *ps = product;
  while (*ps && is_ascii_space((unsigned char)*ps))
    ps++;
  size_t plen = strlen(ps);
  while (plen > 0 && is_ascii_space((unsigned char)ps[plen - 1]))
    plen--;
  return ascii_eq_ci(vs, vlen, "guli") && ascii_eq_ci(ps, plen, "disk");
}
int gu_is_gulikit_update_volume_label(const char *label) {
  if (!label)
    return 0;
  const char *start = label;
  while (*start && is_ascii_space((unsigned char)*start))
    start++;
  size_t len = strlen(start);
  while (len > 0 && is_ascii_space((unsigned char)start[len - 1]))
    len--;
  if (len == 0)
    return 0;
  if (ascii_eq_ci(start, len, "gulikit") ||
      ascii_eq_ci(start, len, "gulikit bt") ||
      ascii_eq_ci(start, len, "gulikitpc05") ||
      ascii_eq_ci(start, len, "gulikit dg3"))
    return 1;
  return len > 8 && ascii_eq_ci(start, 8, "gulikit ");
}
int gu_profile_candidate(uint16_t vendor, uint16_t product, int bot,
                         const char *name, int cached, uint64_t id,
                         uint64_t bound) {
  @autoreleasepool {
    NSString *label = name ? [NSString stringWithUTF8String:name] : nil;
    return (bound && id == bound) || cached ||
           (vendor == 0x34d3 && product == 0x1100) ||
           (bot && (vendor == 0x34d3 ||
                    [label.lowercaseString containsString:@"gul"]));
  }
}
int gu_bluetooth_candidate(uint16_t vendor, uint16_t product, int bot) {
  // NS39 Main and Bluetooth are separate update modes. Main exposes BOT
  // storage too, but that does not provide the Bluetooth vendor command path.
  return bot && !(vendor == 0x34d3 && product == 0x1100);
}
static NSMutableDictionary *profile_state(void) {
  return [@{
    @"bot" : @NO,
    @"cached" : @NO,
    @"guli_disk" : @NO,
    @"storage_identities" : [NSMutableArray new]
  } mutableCopy];
}
static BOOL owned_descendant(uint64_t root, uint64_t nearest) {
  return root && root == nearest;
}
static void observe_child(uint64_t root, uint64_t nearest, uint64_t entry,
                          BOOL interface, BOOL lun, NSDictionary *p,
                          NSMutableDictionary *state, NSMutableArray *errors) {
  if (!owned_descendant(root, nearest))
    return;
  if (interface) {
    if (!p)
      [errors addObject:@"Interface properties unavailable"];
    if (bot_profile(p))
      state[@"bot"] = @YES;
  }
  if (lun) {
    if (!p)
      [errors addObject:@"Storage identity properties unavailable"];
    NSString *vendor =
        [p[@"Vendor Identification"] isKindOfClass:NSString.class]
            ? p[@"Vendor Identification"]
            : nil;
    NSString *product =
        [p[@"Product Identification"] isKindOfClass:NSString.class]
            ? p[@"Product Identification"]
            : nil;
    NSString *revision =
        [p[@"Product Revision Level"] isKindOfClass:NSString.class]
            ? p[@"Product Revision Level"]
            : nil;
    if (gu_cached_storage_profile(vendor.UTF8String, product.UTF8String,
                                  revision.UTF8String))
      state[@"cached"] = @YES;
    if (gu_guli_disk_storage_profile(vendor.UTF8String, product.UTF8String))
      state[@"guli_disk"] = @YES;
    [state[@"storage_identities"] addObject:@{
      @"entry" : @(entry),
      @"vendor" : vendor ?: NSNull.null,
      @"product" : product ?: NSNull.null,
      @"revision" : revision ?: NSNull.null
    }];
  }
}
// Fixture adapter for the same aggregation used by live registry enumeration.
// It accepts already resolved ancestry and never queries IORegistry or USB.
char *gu_collect_profile_fixture(uint64_t root, const char *json) {
  @autoreleasepool {
    NSArray *nodes = [NSJSONSerialization
        JSONObjectWithData:[[NSString stringWithUTF8String:json]
                               dataUsingEncoding:NSUTF8StringEncoding]
                   options:0
                     error:nil];
    NSMutableDictionary *state = profile_state();
    NSMutableArray *errors = [NSMutableArray new];
    for (NSDictionary *node in nodes)
      observe_child(root, [node[@"ancestor"] unsignedLongLongValue],
                    [node[@"entry"] unsignedLongLongValue],
                    [node[@"interface"] boolValue], [node[@"lun"] boolValue],
                    node[@"properties"], state, errors);
    state[@"errors"] = errors;
    NSData *data = [NSJSONSerialization dataWithJSONObject:state
                                                   options:0
                                                     error:nil];
    return data ? strndup(data.bytes, data.length) : NULL;
  }
}
static NSMutableDictionary *candidate(uint64_t id) {
  return [@{
    @"ancestor" : @(id),
    @"generation" : @(id),
    @"main_volume_candidate" : @NO,
    @"bluetooth_transport_candidate" : @NO,
    @"observed_profile" : @NO,
    @"conflicting_model" : @NO,
    @"storage_identities" : [NSMutableArray new],
    @"disks" : [NSMutableArray new]
  } mutableCopy];
}
char *gu_snapshot(uint64_t bound_id) {
  @autoreleasepool {
    NSMutableDictionary<NSNumber *, NSMutableDictionary *> *devices =
        [NSMutableDictionary new];
    NSMutableArray *errors = [NSMutableArray new];
    io_iterator_t iterator = 0;
    if (IOServiceGetMatchingServices(kIOMainPortDefault,
                                     IOServiceMatching("IOUSBHostDevice"),
                                     &iterator)) {
      [errors addObject:@"USB enumeration failed"];
    }
    io_service_t service;
    while (iterator && (service = IOIteratorNext(iterator))) {
      NSDictionary *p = properties(service);
      if (!p)
        [errors addObject:@"USB properties unavailable"];
      io_iterator_t children = 0;
      NSMutableDictionary *state = profile_state();
      if (IORegistryEntryCreateIterator(service, kIOServicePlane,
                                        kIORegistryIterateRecursively,
                                        &children))
        [errors addObject:@"USB child enumeration failed"];
      io_service_t child;
      while (children && (child = IOIteratorNext(children))) {
        BOOL interface = IOObjectConformsTo(child, "IOUSBHostInterface");
        BOOL lun = IOObjectConformsTo(child, "IOSCSILogicalUnitNub");
        if (interface || lun)
          observe_child(entry_id(service), usb_ancestor(child), entry_id(child),
                        interface, lun, properties(child), state, errors);
        IOObjectRelease(child);
      }
      if (children)
        IOObjectRelease(children);
      BOOL bot = [state[@"bot"] boolValue];
      BOOL cached = [state[@"cached"] boolValue];
      BOOL guli_disk = [state[@"guli_disk"] boolValue];
      NSArray *storage = state[@"storage_identities"];
      BOOL observed = [p[@"idVendor"] intValue] == 0x34d3 &&
                      [p[@"idProduct"] intValue] == 0x1100;
      BOOL recognized = guli_disk || gu_profile_candidate(
                                         [p[@"idVendor"] intValue],
                                         [p[@"idProduct"] intValue], bot,
                                         [p[@"USB Vendor Name"] UTF8String],
                                         cached, entry_id(service), bound_id);
      if (recognized) {
        uint64_t id = entry_id(service);
        if (!id)
          [errors addObject:@"USB attachment ID unavailable"];
        else {
          NSMutableDictionary *c = candidate(id);
          if (p[@"idVendor"] && p[@"idProduct"])
            c[@"usb"] =
                @{@"vendor" : p[@"idVendor"], @"product" : p[@"idProduct"]};
          c[@"observed_profile"] =
              (observed || cached || guli_disk) ? @YES : @NO;
          c[@"storage_identities"] = storage;
          c[@"bluetooth_transport_candidate"] =
              (!guli_disk &&
               gu_bluetooth_candidate([p[@"idVendor"] intValue],
                                      [p[@"idProduct"] intValue], bot))
                  ? @YES
                  : @NO;
          devices[@(id)] = c;
        }
      }
      IOObjectRelease(service);
    }
    if (iterator)
      IOObjectRelease(iterator);
    BOOL arbitrationAttempted = bound_id == 0;
    DASessionRef session =
        arbitrationAttempted ? DASessionCreate(kCFAllocatorDefault) : NULL;
    if (arbitrationAttempted && !session)
      [errors addObject:@"Disk Arbitration unavailable"];
    iterator = 0;
    if (IOServiceGetMatchingServices(kIOMainPortDefault,
                                     IOServiceMatching("IOMedia"), &iterator))
      [errors addObject:@"Media enumeration failed"];
    while (iterator && (service = IOIteratorNext(iterator))) {
      NSDictionary *p = properties(service);
      uint64_t id = usb_ancestor(service);
      // A captured USB transport still inventories every USB candidate,
      // but internal media cannot belong to any physical USB ancestor.
      if (bound_id && !id) {
        IOObjectRelease(service);
        continue;
      }
      NSString *bsd = p[@"BSD Name"];
      if (bsd && !arbitrationAttempted) {
        arbitrationAttempted = YES;
        session = DASessionCreate(kCFAllocatorDefault);
        if (!session)
          [errors addObject:@"Disk Arbitration unavailable"];
      }
      DADiskRef disk = session && bsd
                           ? DADiskCreateFromBSDName(kCFAllocatorDefault,
                                                     session, bsd.UTF8String)
                           : NULL;
      NSDictionary *description =
          disk ? CFBridgingRelease(DADiskCopyDescription(disk)) : nil;
      NSString *label =
          description[(__bridge NSString *)kDADiskDescriptionVolumeNameKey];
      BOOL recognized =
          gu_is_gulikit_update_volume_label(label.UTF8String) != 0;
      NSMutableDictionary *c = devices[@(id)];
      if (recognized && !id)
        [errors addObject:@"GuliKit volume has no physical USB ancestor"];
      if (recognized && id && !c) {
        c = candidate(id);
        io_service_t dev = IOServiceGetMatchingService(
            kIOMainPortDefault, IORegistryEntryIDMatching(id));
        if (dev) {
          NSDictionary *dp = properties(dev);
          if (dp[@"idVendor"] && dp[@"idProduct"])
            c[@"usb"] =
                @{@"vendor" : dp[@"idVendor"], @"product" : dp[@"idProduct"]};
          IOObjectRelease(dev);
        }
        devices[@(id)] = c;
      }
      if (c && bsd) {
        if (!description)
          [errors addObject:@"Candidate media description unavailable"];
        NSURL *url =
            description[(__bridge NSString *)kDADiskDescriptionVolumePathKey];
        NSString *trimmedLabel = nonempty_string(label);
        NSMutableDictionary *diskDict = [@{
          @"bsd" : bsd,
          @"mount" : url.path ?: @"",
          @"writable" : [description[(
              __bridge NSString *)kDADiskDescriptionMediaWritableKey] boolValue]
              ? @YES
              : @NO
        } mutableCopy];
        if (trimmedLabel)
          diskDict[@"volume_label"] = trimmedLabel;
        [c[@"disks"] addObject:diskDict];
        if (url) {
          if (c[@"mount"])
            [errors addObject:@"Candidate has multiple mounted volumes"];
          c[@"mount"] = url.path;
          c[@"main_volume_candidate"] = @YES;
        }
      }
      if (disk)
        CFRelease(disk);
      IOObjectRelease(service);
    }
    if (iterator)
      IOObjectRelease(iterator);
    if (session)
      CFRelease(session);
    NSError *error = nil;
    NSData *json =
        [NSJSONSerialization dataWithJSONObject:@{
          @"candidates" : devices.allValues,
          @"incomplete" : errors
        }
                                        options:NSJSONWritingSortedKeys
                                          error:&error];
    return json ? strndup(json.bytes, json.length)
                : strdup("{\"candidates\":[],\"incomplete\":[\"serialization "
                         "failed\"]}");
  }
}

// Read-only IORegistry enumeration of connected USB devices for optional
// multi-device identification. Never opens or captures any USB device.
char *gu_usb_observations(void) {
  @autoreleasepool {
    NSMutableDictionary<NSNumber *, NSMutableDictionary *> *devices =
        [NSMutableDictionary new];
    io_iterator_t iterator = 0;
    if (IOServiceGetMatchingServices(kIOMainPortDefault,
                                     IOServiceMatching("IOUSBHostDevice"),
                                     &iterator) == KERN_SUCCESS &&
        iterator) {
      io_service_t service;
      while ((service = IOIteratorNext(iterator))) {
        uint64_t dev_id = entry_id(service);
        NSDictionary *p = properties(service);
        NSNumber *vid = [p[@"idVendor"] isKindOfClass:NSNumber.class]
                            ? p[@"idVendor"]
                            : nil;
        NSNumber *pid = [p[@"idProduct"] isKindOfClass:NSNumber.class]
                            ? p[@"idProduct"]
                            : nil;
        NSNumber *bcd =
            [p[@"bcdDevice"] isKindOfClass:NSNumber.class]
                ? @([(NSNumber *)p[@"bcdDevice"] unsignedShortValue])
                : nil;
        if (dev_id && vid && pid) {
          NSMutableDictionary *entry = [@{
            @"ancestor" : @(dev_id),
            @"generation" : @(dev_id),
            @"usb" : @{
              @"vendor" : @(vid.unsignedShortValue),
              @"product" : @(pid.unsignedShortValue)
            },
            @"manufacturer" : nonempty_string(p[@"USB Vendor Name"])
                ?: NSNull.null,
            @"product_string" : nonempty_string(p[@"USB Product Name"])
                ?: NSNull.null,
            @"bcd_device" : bcd ?: NSNull.null,
            @"storage_vendor" : NSNull.null,
            @"storage_product" : NSNull.null,
            @"volume_label" : NSNull.null
          } mutableCopy];

          io_iterator_t children = 0;
          if (IORegistryEntryCreateIterator(service, kIOServicePlane,
                                            kIORegistryIterateRecursively,
                                            &children) == KERN_SUCCESS &&
              children) {
            io_service_t child;
            while ((child = IOIteratorNext(children))) {
              if (IOObjectConformsTo(child, "IOSCSILogicalUnitNub") &&
                  owned_descendant(dev_id, usb_ancestor(child))) {
                NSDictionary *cp = properties(child);
                NSString *sv = nonempty_string(cp[@"Vendor Identification"]);
                NSString *sp = nonempty_string(cp[@"Product Identification"]);
                if (sv && entry[@"storage_vendor"] == NSNull.null)
                  entry[@"storage_vendor"] = sv;
                if (sp && entry[@"storage_product"] == NSNull.null)
                  entry[@"storage_product"] = sp;
              }
              IOObjectRelease(child);
            }
            IOObjectRelease(children);
          }
          devices[@(dev_id)] = entry;
        }
        IOObjectRelease(service);
      }
      IOObjectRelease(iterator);
    }

    DASessionRef session = DASessionCreate(kCFAllocatorDefault);
    iterator = 0;
    if (session &&
        IOServiceGetMatchingServices(kIOMainPortDefault,
                                     IOServiceMatching("IOMedia"),
                                     &iterator) == KERN_SUCCESS &&
        iterator) {
      io_service_t service;
      while ((service = IOIteratorNext(iterator))) {
        uint64_t id = usb_ancestor(service);
        NSMutableDictionary *entry = id ? devices[@(id)] : nil;
        if (entry && entry[@"volume_label"] == NSNull.null) {
          NSDictionary *p = properties(service);
          NSString *bsd = [p[@"BSD Name"] isKindOfClass:NSString.class]
                              ? p[@"BSD Name"]
                              : nil;
          DADiskRef disk =
              bsd ? DADiskCreateFromBSDName(kCFAllocatorDefault, session,
                                            bsd.UTF8String)
                  : NULL;
          NSDictionary *description =
              disk ? CFBridgingRelease(DADiskCopyDescription(disk)) : nil;
          NSString *label = nonempty_string(description[(
              __bridge NSString *)kDADiskDescriptionVolumeNameKey]);
          if (label)
            entry[@"volume_label"] = label;
          if (disk)
            CFRelease(disk);
        }
        IOObjectRelease(service);
      }
      IOObjectRelease(iterator);
    }
    if (session)
      CFRelease(session);

    NSError *error = nil;
    NSData *json =
        [NSJSONSerialization dataWithJSONObject:devices.allValues
                                        options:NSJSONWritingSortedKeys
                                          error:&error];
    return json ? strndup(json.bytes, json.length) : strdup("[]");
  }
}

void gu_free(void *value) { free(value); }

char *gu_running_executable_cdhash(void) {
  @autoreleasepool {
    SecCodeRef self = NULL;
    SecStaticCodeRef static_self = NULL;
    CFDictionaryRef information = NULL;
    SecRequirementRef requirement = NULL;
    char *result = NULL;

    if (SecCodeCopySelf(kSecCSDefaultFlags, &self) != errSecSuccess || !self)
      goto cleanup;
    // SecCodeCheckValidity on the dynamic code object is protected against
    // changes to its filesystem source. Repeat after static-info extraction,
    // whose path translation alone does not provide that guarantee.
    if (SecCodeCheckValidity(self, kSecCSDefaultFlags, NULL) != errSecSuccess)
      goto cleanup;
    static_self = (SecStaticCodeRef)self;
    if (SecCodeCopySigningInformation(static_self, kSecCSDefaultFlags,
                                      &information) != errSecSuccess ||
        !information)
      goto cleanup;
    CFDataRef unique =
        (CFDataRef)CFDictionaryGetValue(information, kSecCodeInfoUnique);
    if (!unique || CFGetTypeID(unique) != CFDataGetTypeID() ||
        CFDataGetLength(unique) != 20)
      goto cleanup;

    const UInt8 *bytes = CFDataGetBytePtr(unique);
    char hash[41];
    for (size_t index = 0; index < 20; index++)
      snprintf(hash + index * 2, 3, "%02x", bytes[index]);
    hash[40] = '\0';

    char requirement_text[64];
    snprintf(requirement_text, sizeof(requirement_text), "cdhash H\"%s\"",
             hash);
    CFStringRef requirement_string = CFStringCreateWithCString(
        kCFAllocatorDefault, requirement_text, kCFStringEncodingASCII);
    if (!requirement_string)
      goto cleanup;
    OSStatus status = SecRequirementCreateWithString(
        requirement_string, kSecCSDefaultFlags, &requirement);
    CFRelease(requirement_string);
    if (status != errSecSuccess || !requirement ||
        SecCodeCheckValidity(self, kSecCSDefaultFlags, requirement) !=
            errSecSuccess)
      goto cleanup;

    result = malloc(sizeof(hash));
    if (result)
      memcpy(result, hash, sizeof(hash));

  cleanup:
    if (requirement)
      CFRelease(requirement);
    if (information)
      CFRelease(information);
    if (self)
      CFRelease(self);
    return result;
  }
}

typedef struct {
  IONotificationPortRef port;
  dispatch_queue_t queue;
  io_iterator_t added, removed;
  atomic_uint_fast64_t epoch, arrivals;
} GuWatch;
static void watch_event(void *context, io_iterator_t iterator) {
  GuWatch *watch = context;
  io_service_t entry;
  while ((entry = IOIteratorNext(iterator))) {
    atomic_fetch_add(&watch->epoch, 1);
    if (iterator == watch->added)
      atomic_fetch_add(&watch->arrivals, 1);
    IOObjectRelease(entry);
  }
}
void *gu_watch_open(void) {
  GuWatch *watch = calloc(1, sizeof(*watch));
  if (!watch)
    return NULL;
  atomic_init(&watch->epoch, 0);
  atomic_init(&watch->arrivals, 0);
  watch->port = IONotificationPortCreate(kIOMainPortDefault);
  if (!watch->port) {
    free(watch);
    return NULL;
  }
  watch->queue =
      dispatch_queue_create("lol.mjc.gulikit-usb-watch", DISPATCH_QUEUE_SERIAL);
  IONotificationPortSetDispatchQueue(watch->port, watch->queue);
  if (IOServiceAddMatchingNotification(watch->port, kIOFirstMatchNotification,
                                       IOServiceMatching("IOUSBHostDevice"),
                                       watch_event, watch, &watch->added) ||
      IOServiceAddMatchingNotification(watch->port, kIOTerminatedNotification,
                                       IOServiceMatching("IOUSBHostDevice"),
                                       watch_event, watch, &watch->removed)) {
    IONotificationPortDestroy(watch->port);
    dispatch_sync(watch->queue, ^{
                  });
    if (watch->added)
      IOObjectRelease(watch->added);
    if (watch->removed)
      IOObjectRelease(watch->removed);
    watch->queue = nil;
    free(watch);
    return NULL;
  }
  dispatch_sync(watch->queue, ^{
    watch_event(watch, watch->added);
    watch_event(watch, watch->removed);
  });
  return watch;
}
uint64_t gu_watch_epoch(void *context) {
  GuWatch *watch = context;
  dispatch_sync(watch->queue, ^{
                });
  return atomic_load(&watch->epoch);
}
void gu_watch_state(void *context, uint64_t *epoch, uint64_t *arrivals) {
  GuWatch *watch = context;
  dispatch_sync(watch->queue, ^{
    *epoch = atomic_load(&watch->epoch);
    *arrivals = atomic_load(&watch->arrivals);
  });
}
void gu_watch_close(void *context) {
  GuWatch *watch = context;
  IONotificationPortSetDispatchQueue(watch->port, NULL);
  dispatch_sync(watch->queue, ^{
                });
  IONotificationPortDestroy(watch->port);
  IOObjectRelease(watch->added);
  IOObjectRelease(watch->removed);
  watch->queue = nil;
  free(watch);
}

@interface GuTransport : NSObject
@property IOUSBHostDevice *device;
@property IOUSBHostInterface *interface;
@property IOUSBHostPipe *input;
@property IOUSBHostPipe *output;
@property uint8_t inputAddress;
@property uint8_t outputAddress;
@property BOOL trace;
@property NSUInteger transferSequence;
@end
@implementation GuTransport
@end
static void surrender_transport(GuTransport *transport) {
  [transport.interface destroy];
  // DeviceSurrender is bit0 in the public Apple SDK; ordinary destroy resets.
  [transport.device destroyWithOptions:1U];
}
static void error_text(char *buffer, size_t size, NSString *text) {
  if (size)
    snprintf(buffer, size, "%s", text.UTF8String ?: "unknown IOUSBHost error");
}
static double trace_time(void) {
  struct timespec value;
  clock_gettime(CLOCK_MONOTONIC, &value);
  return (double)value.tv_sec + (double)value.tv_nsec / 1e9;
}
static BOOL trace_enabled(void) {
  const char *value = getenv("GULIKIT_USB_TRACE");
  return value && strcmp(value, "1") == 0;
}
static IOUSBHostInterestHandler trace_interest(const char *scope) {
  if (!trace_enabled())
    return nil;
  return ^(IOUSBHostObject *object, uint32_t type, void *argument) {
    (void)object;
    (void)argument;
    fprintf(stderr, "USB_INTEREST mono=%.6f scope=%s message=0x%08x\n",
            trace_time(), scope, type);
  };
}
void *gu_usb_open(uint64_t id, char *message, size_t capacity) {
  @autoreleasepool {
    if (![IOUSBHostDevice
            instancesRespondToSelector:@selector(destroyWithOptions:)]) {
      error_text(message, capacity,
                 @"Native ownership requires documented DeviceSurrender "
                 @"support; capture refused");
      return NULL;
    }
    io_service_t service = IOServiceGetMatchingService(
        kIOMainPortDefault, IORegistryEntryIDMatching(id));
    if (!service) {
      error_text(message, capacity, @"Selected USB attachment disappeared");
      return NULL;
    }
    NSError *error = nil;
    GuTransport *transport = [GuTransport new];
    transport.trace = trace_enabled();
    if (transport.trace)
      fprintf(stderr, "USB_CAPTURE_BEGIN mono=%.6f ancestor=%llu\n",
              trace_time(), (unsigned long long)id);
    // Modern Capture includes MSC interfaces. DeviceSurrender releases capture
    // without resetting update mode, including when acquisition fails.
    transport.device = [[IOUSBHostDevice alloc]
        initWithIOService:service
                  options:IOUSBHostObjectInitOptionsDeviceCapture
                    queue:nil
                    error:&error
          interestHandler:trace_interest("device")];
    if (!transport.device) {
      IOObjectRelease(service);
      if ([error.domain isEqualToString:@"IOUSBHostErrorDomain"] &&
          error.code == kIOReturnNotPrivileged)
        error_text(message, capacity,
                   @"USB capture denied (kIOReturnNotPrivileged). Relaunch the "
                    "desktop updater and approve the administrator prompt, "
                    "or run the CLI with administrator privileges.");
      else
        error_text(message, capacity, error.description);
      return NULL;
    }
    mach_timespec_t deadline = {5, 0};
    kern_return_t quiet = IOServiceWaitQuiet(service, &deadline);
    if (quiet != KERN_SUCCESS) {
      IOObjectRelease(service);
      error_text(
          message, capacity,
          [NSString stringWithFormat:@"Capture did not reach quiet state: 0x%x",
                                     quiet]);
      surrender_transport(transport);
      return NULL;
    }
    io_iterator_t children = 0;
    kern_return_t kr = IORegistryEntryCreateIterator(
        service, kIOServicePlane, kIORegistryIterateRecursively, &children);
    IOObjectRelease(service);
    if (kr) {
      error_text(message, capacity, @"Interface enumeration failed");
      surrender_transport(transport);
      return NULL;
    }
    io_service_t child;
    unsigned matches = 0;
    while ((child = IOIteratorNext(children))) {
      if (!owned_descendant(id, usb_ancestor(child))) {
        IOObjectRelease(child);
        continue;
      }
      if (IOObjectConformsTo(child, "IOUSBHostInterface") &&
          bot_profile(properties(child))) {
        matches++;
        if (matches == 1)
          transport.interface = [[IOUSBHostInterface alloc]
              initWithIOService:child
                        options:0
                          queue:nil
                          error:&error
                interestHandler:trace_interest("interface")];
      }
      IOObjectRelease(child);
    }
    IOObjectRelease(children);
    if (matches != 1 || !transport.interface) {
      error_text(message, capacity,
                 error.description ?: @"Expected one BOT interface");
      surrender_transport(transport);
      return NULL;
    }
    const IOUSBInterfaceDescriptor *interface =
        transport.interface.interfaceDescriptor;
    const IOUSBConfigurationDescriptor *config =
        transport.interface.configurationDescriptor;
    if (!interface || !config) {
      error_text(message, capacity, @"Descriptors unavailable after capture");
      surrender_transport(transport);
      return NULL;
    }
    const uint8_t *bytes = (const uint8_t *)config;
    NSUInteger total = OSSwapLittleToHostInt16(config->wTotalLength);
    uint8_t input = 0, output = 0;
    BOOL ours = NO, valid = YES;
    for (NSUInteger offset = 0; offset + 2 <= total;) {
      uint8_t length = bytes[offset], type = bytes[offset + 1];
      if (length < 2 || offset + length > total) {
        valid = NO;
        break;
      }
      if (type == 4 && length >= 9)
        ours = bytes[offset + 2] == interface->bInterfaceNumber &&
               bytes[offset + 3] == interface->bAlternateSetting;
      if (ours && type == 5 && length >= 7 && (bytes[offset + 3] & 3) == 2) {
        uint8_t address = bytes[offset + 2];
        if (address & 0x80) {
          if (input)
            valid = NO;
          input = address;
        } else {
          if (output)
            valid = NO;
          output = address;
        }
      }
      offset += length;
    }
    if (valid && input && output) {
      transport.input = [transport.interface copyPipeWithAddress:input
                                                           error:&error];
      transport.output = [transport.interface copyPipeWithAddress:output
                                                            error:&error];
    }
    if (!transport.input || !transport.output ||
        ![transport.input respondsToSelector:@selector(clearStallWithError:)]) {
      error_text(message, capacity,
                 error.description ?: @"Invalid bulk endpoint descriptors");
      surrender_transport(transport);
      return NULL;
    }
    transport.inputAddress = input;
    transport.outputAddress = output;
    if (transport.trace)
      fprintf(stderr, "USB_CAPTURE_READY mono=%.6f in=0x%02x out=0x%02x\n",
              trace_time(), input, output);
    return (__bridge_retained void *)transport;
  }
}
// IOUSBHost's current stall namespace differs from legacy IOUSBFamily.
int gu_usb_failure_kind(int32_t code) {
  if (code == (int32_t)0xe0005000U || code == (int32_t)kIOUSBPipeStalled)
    return 1;
  if (code == (int32_t)kIOReturnTimeout ||
      code == (int32_t)kIOUSBTransactionTimeout)
    return 2;
  return 0;
}
int gu_usb_transfer(void *context, int input, uint8_t *bytes, size_t length,
                    double timeout, size_t *actual, int *failure_kind,
                    char *message, size_t capacity) {
  @autoreleasepool {
    GuTransport *transport = (__bridge GuTransport *)context;
    NSMutableData *data = [NSMutableData dataWithLength:length];
    if (!input)
      memcpy(data.mutableBytes, bytes, length);
    NSError *error = nil;
    NSUInteger count = 0;
    NSUInteger sequence = ++transport.transferSequence;
    double started = trace_time();
    if (transport.trace)
      fprintf(
          stderr,
          "USB_STAGE_BEGIN mono=%.6f sequence=%lu direction=%s requested=%zu\n",
          started, (unsigned long)sequence, input ? "in" : "out", length);
    BOOL result = [(input ? transport.input
                          : transport.output) sendIORequestWithData:data
                                                   bytesTransferred:&count
                                                  completionTimeout:timeout
                                                              error:&error];
    if (transport.trace)
      fprintf(stderr,
              "USB_STAGE_END mono=%.6f sequence=%lu elapsed=%.6f actual=%lu "
              "success=%d code=0x%08x\n",
              trace_time(), (unsigned long)sequence, trace_time() - started,
              (unsigned long)count, (int)result, (unsigned)(int32_t)error.code);
    *actual = count;
    *failure_kind =
        !result && [error.domain isEqualToString:IOUSBHostErrorDomain]
            ? gu_usb_failure_kind((int32_t)error.code)
            : 0;
    if (input)
      memcpy(bytes, data.bytes, MIN(count, length));
    if (!result)
      error_text(message, capacity, error.description);
    return result ? 0 : -1;
  }
}
int gu_usb_clear_stall(void *context, char *message, size_t capacity) {
  @autoreleasepool {
    GuTransport *transport = (__bridge GuTransport *)context;
    NSError *error = nil;
    // Public IOUSBHostPipe operation clears the IN halt and resets its toggle.
    // It has no caller-configurable timeout; retain this claim until it
    // returns.
    BOOL result = [transport.input clearStallWithError:&error];
    if (!result)
      error_text(message, capacity, error.description);
    return result ? 0 : -1;
  }
}
void gu_usb_surrender(void *context) {
  @autoreleasepool {
    GuTransport *transport = CFBridgingRelease(context);
    if (transport.trace)
      fprintf(stderr, "USB_CLOSE_BEGIN mono=%.6f surrender=1\n", trace_time());
    surrender_transport(transport);
    if (transport.trace)
      fprintf(stderr, "USB_CLOSE_END mono=%.6f surrender=1\n", trace_time());
  }
}
int gu_max_lun_result(int succeeded, size_t actual, int32_t code) {
  if (succeeded && actual == 1)
    return 0;
  return !succeeded && actual == 0 && gu_usb_failure_kind(code) == 1 ? 1 : -1;
}
int gu_usb_max_lun(void *context, uint8_t *value, char *message,
                   size_t capacity) {
  @autoreleasepool {
    GuTransport *transport = (__bridge GuTransport *)context;
    IOUSBDeviceRequest request = {
        .bmRequestType = 0xa1,
        .bRequest = 0xfe,
        .wValue = 0,
        .wIndex = transport.interface.interfaceDescriptor->bInterfaceNumber,
        .wLength = 1};
    NSMutableData *data = [NSMutableData dataWithLength:1];
    NSUInteger actual = 0;
    NSError *error = nil;
    BOOL result = [transport.interface sendDeviceRequest:request
                                                    data:data
                                        bytesTransferred:&actual
                                       completionTimeout:5
                                                   error:&error];
    int decoded =
        gu_max_lun_result(result, actual,
                          [error.domain isEqualToString:IOUSBHostErrorDomain]
                              ? (int32_t)error.code
                              : 0);
    if (decoded < 0) {
      error_text(message, capacity, error.description ?: @"Short GET_MAX_LUN");
      return -1;
    }
    *value = decoded == 1 ? 0 : ((const uint8_t *)data.bytes)[0];
    return decoded;
  }
}
uint32_t gu_entry_hold(uint64_t id) {
  return IOServiceGetMatchingService(kIOMainPortDefault,
                                     IORegistryEntryIDMatching(id));
}
void gu_entry_release(uint32_t entry) { IOObjectRelease(entry); }
int gu_usb_endpoint_status(void *context, int input, uint8_t *address,
                           uint16_t *status, char *message, size_t capacity) {
  @autoreleasepool {
    GuTransport *transport = (__bridge GuTransport *)context;
    *address = input ? transport.inputAddress : transport.outputAddress;
    IOUSBDeviceRequest request = {.bmRequestType = 0x82,
                                  .bRequest = 0,
                                  .wValue = 0,
                                  .wIndex = *address,
                                  .wLength = 2};
    NSMutableData *data = [NSMutableData dataWithLength:2];
    NSUInteger actual = 0;
    NSError *error = nil;
    BOOL result = [transport.device sendDeviceRequest:request
                                                 data:data
                                     bytesTransferred:&actual
                                    completionTimeout:5
                                                error:&error];
    if (!result || actual != 2) {
      error_text(message, capacity,
                 error.description ?: @"Short endpoint GET_STATUS");
      return -1;
    }
    const uint8_t *bytes = data.bytes;
    *status = bytes[0] | ((uint16_t)bytes[1] << 8);
    return 0;
  }
}
char *gu_usb_description(void *context) {
  @autoreleasepool {
    GuTransport *transport = (__bridge GuTransport *)context;
    const IOUSBConfigurationDescriptor *config =
        transport.interface.configurationDescriptor;
    const IOUSBInterfaceDescriptor *interface =
        transport.interface.interfaceDescriptor;
    if (!config || !interface)
      return strdup(
          "USB descriptors unavailable during diagnostic description");
    unsigned total = OSSwapLittleToHostInt16(config->wTotalLength);
    // The owned object's public descriptor storage is already used during
    // endpoint validation. Bound diagnostic output; perform no USB request.
    NSMutableString *raw = [NSMutableString new];
    if (total >= sizeof(*config) && total <= 4096) {
      const uint8_t *bytes = (const uint8_t *)config;
      for (unsigned i = 0; i < total; i++)
        [raw appendFormat:@"%02x", bytes[i]];
    } else
      [raw appendString:@"omitted: descriptor length outside diagnostic bound"];
    return strdup(
        [NSString
            stringWithFormat:
                @"configuration=%u interface=%u alternate=%u bulk_in=0x%02x "
                @"bulk_out=0x%02x configuration_total=%u raw_configuration=%@",
                config->bConfigurationValue, interface->bInterfaceNumber,
                interface->bAlternateSetting, transport.inputAddress,
                transport.outputAddress, total, raw]
            .UTF8String);
  }
}

// --- NS35 Switch 2 Dock USB EP0 control-transfer bridge ---

typedef struct {
  IOUSBDeviceInterface182 **dev;
  BOOL opened;
} GuNs35Handle;

int gu_ns35_classify_iokit_error(int32_t code) {
  if (code == (int32_t)kIOReturnSuccess)
    return 0;
  if (code == (int32_t)kIOReturnTimeout ||
      code == (int32_t)kIOReturnNotResponding ||
      code == (int32_t)kIOUSBTransactionTimeout)
    return 1;
  if (code == (int32_t)kIOReturnNoDevice || code == (int32_t)kIOReturnAborted ||
      code == (int32_t)kIOReturnNotAttached ||
      code == (int32_t)kIOReturnOffline)
    return 2;
  if (code == (int32_t)kIOUSBPipeStalled || code == (int32_t)0xe0005000U)
    return 3;
  return 4;
}

// Read-only IORegistry scan for NS35 USB devices matching (0x343c, 0x0000) or
// (0x1f29, 0x0000). Never opens or captures any device.
char *gu_ns35_discover(void) {
  @autoreleasepool {
    NSMutableArray *results = [NSMutableArray new];
    io_iterator_t iterator = 0;
    if (IOServiceGetMatchingServices(kIOMainPortDefault,
                                     IOServiceMatching("IOUSBHostDevice"),
                                     &iterator) == KERN_SUCCESS &&
        iterator) {
      io_service_t service;
      while ((service = IOIteratorNext(iterator))) {
        uint64_t dev_id = entry_id(service);
        NSDictionary *p = properties(service);
        NSNumber *vid = [p[@"idVendor"] isKindOfClass:NSNumber.class]
                            ? p[@"idVendor"]
                            : nil;
        NSNumber *pid = [p[@"idProduct"] isKindOfClass:NSNumber.class]
                            ? p[@"idProduct"]
                            : nil;
        if (dev_id && vid && pid) {
          uint16_t vendor = vid.unsignedShortValue;
          uint16_t product = pid.unsignedShortValue;
          if ((vendor == 0x343c && product == 0x0000) ||
              (vendor == 0x1f29 && product == 0x0000)) {
            NSString *productString = nonempty_string(p[@"USB Product Name"]);
            [results addObject:@{
              @"entry_id" : @(dev_id),
              @"vendor" : @(vendor),
              @"product" : @(product),
              @"product_string" : productString ?: NSNull.null
            }];
          }
        }
        IOObjectRelease(service);
      }
      IOObjectRelease(iterator);
    }
    NSError *error = nil;
    NSData *json =
        [NSJSONSerialization dataWithJSONObject:results
                                        options:NSJSONWritingSortedKeys
                                          error:&error];
    return json ? strndup(json.bytes, json.length) : strdup("[]");
  }
}

void *gu_ns35_open(uint64_t id, char *message, size_t capacity) {
  @autoreleasepool {
    io_service_t service = IOServiceGetMatchingService(
        kIOMainPortDefault, IORegistryEntryIDMatching(id));
    if (!service) {
      error_text(message, capacity, @"Selected NS35 USB device disappeared");
      return NULL;
    }

    IOCFPlugInInterface **plugIn = NULL;
    SInt32 score = 0;
    kern_return_t kr = IOCreatePlugInInterfaceForService(
        service, kIOUSBDeviceUserClientTypeID, kIOCFPlugInInterfaceID, &plugIn,
        &score);
    IOObjectRelease(service);
    if (kr != kIOReturnSuccess || !plugIn) {
      error_text(
          message, capacity,
          [NSString
              stringWithFormat:@"Failed to create IOKit USB plugin interface "
                               @"for NS35: 0x%08x",
                               (unsigned)kr]);
      return NULL;
    }

    IOUSBDeviceInterface182 **dev = NULL;
    HRESULT hr = (*plugIn)->QueryInterface(
        plugIn, CFUUIDGetUUIDBytes(kIOUSBDeviceInterfaceID182), (LPVOID *)&dev);
    (*plugIn)->Release(plugIn);
    if (hr != S_OK || !dev) {
      error_text(
          message, capacity,
          [NSString
              stringWithFormat:@"Failed to query IOUSBDeviceInterface182 for "
                               @"NS35: 0x%08x",
                               (unsigned)hr]);
      return NULL;
    }

    IOReturn openKr = (*dev)->USBDeviceOpen(dev);
    if (openKr == kIOReturnExclusiveAccess) {
      openKr = (*dev)->USBDeviceOpenSeize(dev);
    }
    if (openKr != kIOReturnSuccess) {
      (*dev)->Release(dev);
      if (openKr == kIOReturnNotPrivileged) {
        error_text(message, capacity,
                   @"NS35 USB open denied (kIOReturnNotPrivileged). Relaunch "
                    "the desktop updater and approve the administrator prompt, "
                    "or run the CLI with administrator privileges.");
      } else {
        error_text(
            message, capacity,
            [NSString stringWithFormat:@"Failed to open NS35 USB device: "
                                       @"0x%08x",
                                       (unsigned)openKr]);
      }
      return NULL;
    }

    GuNs35Handle *handle = calloc(1, sizeof(*handle));
    if (!handle) {
      (*dev)->USBDeviceClose(dev);
      (*dev)->Release(dev);
      error_text(message, capacity, @"Out of memory allocating NS35 handle");
      return NULL;
    }
    handle->dev = dev;
    handle->opened = YES;
    return handle;
  }
}

int gu_ns35_control_transfer(void *context, uint8_t request_type,
                             uint8_t request, uint16_t value, uint16_t index,
                             uint8_t *bytes, uint16_t length,
                             uint32_t timeout_ms, size_t *actual, char *message,
                             size_t capacity) {
  @autoreleasepool {
    if (!context) {
      if (actual)
        *actual = 0;
      error_text(message, capacity, @"NS35 USB handle is closed");
      return 4;
    }
    GuNs35Handle *handle = context;
    IOUSBDevRequestTO req;
    memset(&req, 0, sizeof(req));
    req.bmRequestType = request_type;
    req.bRequest = request;
    req.wValue = value;
    req.wIndex = index;
    req.wLength = length;
    req.pData = bytes;
    req.wLenDone = 0;
    req.noDataTimeout = timeout_ms;
    req.completionTimeout = timeout_ms;

    IOReturn kr = (*handle->dev)->DeviceRequestTO(handle->dev, &req);
    if (actual)
      *actual = (size_t)req.wLenDone;
    int kind = gu_ns35_classify_iokit_error((int32_t)kr);
    if (kind != 0) {
      error_text(
          message, capacity,
          [NSString
              stringWithFormat:@"NS35 EP0 control transfer failed "
                               @"(bmRequestType=0x%02x bRequest=0x%02x "
                               @"wValue=0x%04x wIndex=0x%04x len=%u): 0x%08x",
                               request_type, request, value, index, length,
                               (unsigned)kr]);
    }
    return kind;
  }
}

void gu_ns35_close(void *context) {
  if (!context)
    return;
  GuNs35Handle *handle = context;
  if (handle->dev) {
    if (handle->opened) {
      (*handle->dev)->USBDeviceClose(handle->dev);
      handle->opened = NO;
    }
    (*handle->dev)->Release(handle->dev);
    handle->dev = NULL;
  }
  free(handle);
}
