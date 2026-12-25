/*
 * Thin Win32 ownership and I/O bridge for GuliKit Updater.
 *
 * Firmware compatibility, protocol validation, and update policy live in Rust.
 * Uses only standard Windows SDK headers and loads winusb.dll dynamically so
 * static builds never require winusb.lib or non-system DLLs.
 */

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#if defined(_MSC_VER)
#pragma warning(push, 3)
#pragma warning(disable : 4115 4201 5105)
#endif
/* clang-format off */
/* windows.h must precede dependent Windows SDK headers. */
#include <windows.h>
#include <cfgmgr32.h>
#include <setupapi.h>
#include <winioctl.h>
#include <ntddscsi.h>
/* clang-format on */
#if defined(_MSC_VER)
#pragma warning(pop)
#endif

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Standard device interface GUIDs defined locally to avoid INITGUID collisions.
 */
static const GUID GU_GUID_DEVINTERFACE_DISK = {
    0x53f56307U,
    0xb6bf,
    0x11d0,
    {0x94, 0xf2, 0x00, 0xa0, 0xc9, 0x1e, 0xfb, 0x8b},
};

static const GUID GU_GUID_DEVINTERFACE_USB_DEVICE = {
    0xa5dcbf10U,
    0x6530,
    0x11d2,
    {0x90, 0x1f, 0x00, 0xc0, 0x4f, 0xb9, 0x51, 0xed},
};

#ifdef DEVPROP_TYPE_FILETIME
/* DEVPKEY_Device_LastArrivalDate: {83da6326-97a6-4088-9453-a1923f573b29}, pid
 * 102. */
static const DEVPROPKEY GU_PKEY_LAST_ARRIVAL_DATE = {
    {0x83da6326U,
     0x97a6,
     0x4088,
     {0x94, 0x53, 0xa1, 0x92, 0x3f, 0x57, 0x3b, 0x29}},
    102U,
};
#endif

#ifndef ERROR_NO_SUCH_DEVICE
#define ERROR_NO_SUCH_DEVICE 433L
#endif

#ifndef ERROR_TIMEOUT
#define ERROR_TIMEOUT 1460L
#endif

#ifndef ERROR_PIPE_NOT_CONNECTED
#define ERROR_PIPE_NOT_CONNECTED 233L
#endif

#ifndef USBD_STATUS_STALL_PID
#define USBD_STATUS_STALL_PID 0xC0000004UL
#endif

#ifndef FILE_READ_ONLY_VOLUME
#define FILE_READ_ONLY_VOLUME 0x00080000UL
#endif

#ifndef IOCTL_STORAGE_CHECK_VERIFY2
#define IOCTL_STORAGE_CHECK_VERIFY2                                            \
  CTL_CODE(IOCTL_STORAGE_BASE, 0x0200, METHOD_BUFFERED, FILE_ANY_ACCESS)
#endif

#ifndef IOCTL_DISK_IS_WRITABLE
#define IOCTL_DISK_IS_WRITABLE                                                 \
  CTL_CODE(IOCTL_DISK_BASE, 0x0009, METHOD_BUFFERED, FILE_ANY_ACCESS)
#endif

/* --- String and buffer helpers --- */

static int gu_ascii_lower(int ch) {
  if (ch >= 'A' && ch <= 'Z') {
    return ch - 'A' + 'a';
  }
  return ch;
}

static int gu_ascii_is_space(unsigned char ch) {
  return ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '\f' ||
         ch == '\v';
}

static int gu_ascii_eq_ci(const char *a, const char *b) {
  if (!a || !b) {
    return 0;
  }
  while (*a && *b) {
    if (gu_ascii_lower((unsigned char)*a) !=
        gu_ascii_lower((unsigned char)*b)) {
      return 0;
    }
    a++;
    b++;
  }
  return *a == '\0' && *b == '\0';
}

static int gu_ascii_starts_with_ci_n(const char *s, const char *prefix,
                                     size_t n) {
  size_t i;
  for (i = 0; i < n; i++) {
    if (s[i] == '\0' || gu_ascii_lower((unsigned char)s[i]) !=
                            gu_ascii_lower((unsigned char)prefix[i])) {
      return 0;
    }
  }
  return 1;
}

static int gu_hex_val(unsigned char ch) {
  if (ch >= '0' && ch <= '9') {
    return ch - '0';
  }
  if (ch >= 'a' && ch <= 'f') {
    return 10 + (ch - 'a');
  }
  if (ch >= 'A' && ch <= 'F') {
    return 10 + (ch - 'A');
  }
  return -1;
}

static int gu_parse_hex_u16(const char *s, size_t digits, uint16_t *out) {
  uint16_t val = 0;
  size_t i;
  for (i = 0; i < digits; i++) {
    int d = gu_hex_val((unsigned char)s[i]);
    if (d < 0) {
      return 0;
    }
    val = (uint16_t)((val << 4) | (uint16_t)d);
  }
  *out = val;
  return 1;
}

static void gu_set_error(char *buf, size_t cap, const char *msg) {
  size_t len;
  if (!buf || cap == 0) {
    return;
  }
  if (!msg) {
    msg = "unknown Windows error";
  }
  len = strlen(msg);
  if (len >= cap) {
    len = cap - 1;
  }
  memcpy(buf, msg, len);
  buf[len] = '\0';
}

static char *gu_strdup_ascii(const char *s) {
  size_t len;
  char *copy;
  if (!s) {
    return NULL;
  }
  len = strlen(s);
  copy = (char *)malloc(len + 1);
  if (!copy) {
    return NULL;
  }
  memcpy(copy, s, len + 1);
  return copy;
}

static char *gu_strdup_trimmed(const char *s) {
  const char *start;
  size_t len;
  char *copy;
  if (!s) {
    return NULL;
  }
  start = s;
  while (*start && gu_ascii_is_space((unsigned char)*start)) {
    start++;
  }
  len = strlen(start);
  while (len > 0 && gu_ascii_is_space((unsigned char)start[len - 1])) {
    len--;
  }
  if (len == 0) {
    return NULL;
  }
  copy = (char *)malloc(len + 1);
  if (!copy) {
    return NULL;
  }
  memcpy(copy, start, len);
  copy[len] = '\0';
  return copy;
}

static char *gu_wide_to_utf8(const WCHAR *ws) {
  int needed;
  char *out;
  if (!ws || ws[0] == L'\0') {
    return NULL;
  }
  needed = WideCharToMultiByte(CP_UTF8, 0, ws, -1, NULL, 0, NULL, NULL);
  if (needed <= 1) {
    return NULL;
  }
  out = (char *)malloc((size_t)needed);
  if (!out) {
    return NULL;
  }
  if (WideCharToMultiByte(CP_UTF8, 0, ws, -1, out, needed, NULL, NULL) <= 0) {
    free(out);
    return NULL;
  }
  return out;
}

static char *gu_wide_to_utf8_trimmed(const WCHAR *ws) {
  char *raw = gu_wide_to_utf8(ws);
  char *trimmed;
  if (!raw) {
    return NULL;
  }
  trimmed = gu_strdup_trimmed(raw);
  free(raw);
  return trimmed;
}

static WCHAR *gu_utf8_to_wide(const char *s) {
  int needed;
  WCHAR *out;
  if (!s) {
    return NULL;
  }
  needed = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, NULL, 0);
  if (needed <= 0) {
    return NULL;
  }
  out = (WCHAR *)malloc((size_t)needed * sizeof(WCHAR));
  if (!out) {
    return NULL;
  }
  if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, out, needed) <=
      0) {
    free(out);
    return NULL;
  }
  return out;
}

static int gu_wide_eq_ci(const WCHAR *a, const WCHAR *b) {
  if (!a || !b) {
    return 0;
  }
  while (*a && *b) {
    WCHAR ca = *a;
    WCHAR cb = *b;
    if (ca >= L'A' && ca <= L'Z') {
      ca = (WCHAR)(ca - L'A' + L'a');
    }
    if (cb >= L'A' && cb <= L'Z') {
      cb = (WCHAR)(cb - L'A' + L'a');
    }
    if (ca != cb) {
      return 0;
    }
    a++;
    b++;
  }
  return *a == L'\0' && *b == L'\0';
}

/* Dynamic UTF-8 string builder with overflow-checked growth. */
typedef struct {
  char *data;
  size_t len;
  size_t cap;
  int oom;
} GuBuf;

static int gu_buf_reserve(GuBuf *buf, size_t extra) {
  size_t needed;
  size_t new_cap;
  char *next;
  if (buf->oom) {
    return 0;
  }
  if (extra > SIZE_MAX - buf->len - 1) {
    buf->oom = 1;
    return 0;
  }
  needed = buf->len + extra + 1;
  if (needed <= buf->cap) {
    return 1;
  }
  new_cap = buf->cap == 0 ? 512 : buf->cap;
  while (new_cap < needed) {
    if (new_cap > SIZE_MAX / 2) {
      new_cap = needed;
      break;
    }
    new_cap *= 2;
  }
  next = (char *)realloc(buf->data, new_cap);
  if (!next) {
    buf->oom = 1;
    return 0;
  }
  buf->data = next;
  buf->cap = new_cap;
  return 1;
}

static void gu_buf_append_mem(GuBuf *buf, const char *s, size_t n) {
  if (!gu_buf_reserve(buf, n)) {
    return;
  }
  memcpy(buf->data + buf->len, s, n);
  buf->len += n;
  buf->data[buf->len] = '\0';
}

static void gu_buf_append(GuBuf *buf, const char *s) {
  gu_buf_append_mem(buf, s, strlen(s));
}

static void gu_buf_append_u64(GuBuf *buf, uint64_t val) {
  char tmp[32];
  int n = snprintf(tmp, sizeof(tmp), "%llu", (unsigned long long)val);
  if (n > 0) {
    gu_buf_append_mem(buf, tmp, (size_t)n);
  }
}

static void gu_buf_append_json_str(GuBuf *buf, const char *s) {
  const unsigned char *p;
  if (!s) {
    gu_buf_append(buf, "null");
    return;
  }
  gu_buf_append_mem(buf, "\"", 1);
  for (p = (const unsigned char *)s; *p != '\0'; p++) {
    unsigned char ch = *p;
    switch (ch) {
    case '"':
      gu_buf_append_mem(buf, "\\\"", 2);
      break;
    case '\\':
      gu_buf_append_mem(buf, "\\\\", 2);
      break;
    case '\b':
      gu_buf_append_mem(buf, "\\b", 2);
      break;
    case '\f':
      gu_buf_append_mem(buf, "\\f", 2);
      break;
    case '\n':
      gu_buf_append_mem(buf, "\\n", 2);
      break;
    case '\r':
      gu_buf_append_mem(buf, "\\r", 2);
      break;
    case '\t':
      gu_buf_append_mem(buf, "\\t", 2);
      break;
    default:
      if (ch < 0x20U) {
        char esc[8];
        int n = snprintf(esc, sizeof(esc), "\\u%04x", (unsigned int)ch);
        if (n > 0) {
          gu_buf_append_mem(buf, esc, (size_t)n);
        }
      } else {
        gu_buf_append_mem(buf, (const char *)&ch, 1);
      }
      break;
    }
  }
  gu_buf_append_mem(buf, "\"", 1);
}

static void gu_buf_free(GuBuf *buf) {
  free(buf->data);
  buf->data = NULL;
  buf->len = 0;
  buf->cap = 0;
}

/* --- Error-string list --- */

typedef struct {
  char **items;
  size_t count;
  size_t cap;
} GuStrList;

static void gu_strlist_push_owned(GuStrList *list, char *owned) {
  char **next;
  size_t new_cap;
  if (!owned) {
    return;
  }
  if (list->count == list->cap) {
    new_cap = list->cap == 0 ? 4 : list->cap * 2;
    next = (char **)realloc(list->items, new_cap * sizeof(char *));
    if (!next) {
      free(owned);
      return;
    }
    list->items = next;
    list->cap = new_cap;
  }
  list->items[list->count++] = owned;
}

static void gu_strlist_push_copy(GuStrList *list, const char *msg) {
  gu_strlist_push_owned(list, gu_strdup_ascii(msg));
}

static void gu_strlist_free(GuStrList *list) {
  size_t i;
  for (i = 0; i < list->count; i++) {
    free(list->items[i]);
  }
  free(list->items);
  list->items = NULL;
  list->count = 0;
  list->cap = 0;
}

/* --- Discovery data structures --- */

typedef struct {
  uint8_t usb_class;
  uint8_t usb_subclass;
  uint8_t usb_protocol;
} GuUsbIface;

typedef struct {
  DWORD device_number;
  char *mount_point;
  char *fs_type;
  char *label;
  int writable;
  int attached;
} GuVolumeInfo;

typedef struct {
  char *device_name;
  char *device_path;
  char *vendor;
  char *product;
  char *revision;
  int has_disk_node;
  int read_only;
  DWORD device_number;
  GuVolumeInfo *volumes;
  size_t volume_count;
  size_t volume_cap;
} GuStorageInfo;

typedef struct {
  char *instance_id;
  WCHAR *instance_id_w;
  char *location_path;
  char *session_token;
  char *manufacturer;
  char *product;
  uint16_t vendor;
  uint16_t product_id;
  int configured;
  GuUsbIface *interfaces;
  size_t iface_count;
  size_t iface_cap;
  GuStorageInfo *storage;
  size_t storage_count;
  size_t storage_cap;
  GuStrList incomplete;
} GuUsbNode;

typedef struct {
  char *instance_id;
  char *location_path;
  char *session_token;
  uint16_t vendor;
  uint16_t product;
  char *product_string;
} GuNs35Info;

static void gu_free_volume_contents(GuVolumeInfo *vol) {
  free(vol->mount_point);
  free(vol->fs_type);
  free(vol->label);
  memset(vol, 0, sizeof(*vol));
}

static void gu_free_storage_contents(GuStorageInfo *st) {
  size_t i;
  free(st->device_name);
  free(st->device_path);
  free(st->vendor);
  free(st->product);
  free(st->revision);
  for (i = 0; i < st->volume_count; i++) {
    gu_free_volume_contents(&st->volumes[i]);
  }
  free(st->volumes);
  memset(st, 0, sizeof(*st));
}

static void gu_free_usb_node_contents(GuUsbNode *node) {
  size_t i;
  free(node->instance_id);
  free(node->instance_id_w);
  free(node->location_path);
  free(node->session_token);
  free(node->manufacturer);
  free(node->product);
  free(node->interfaces);
  for (i = 0; i < node->storage_count; i++) {
    gu_free_storage_contents(&node->storage[i]);
  }
  free(node->storage);
  gu_strlist_free(&node->incomplete);
  memset(node, 0, sizeof(*node));
}

static void gu_free_ns35_contents(GuNs35Info *ns35) {
  free(ns35->instance_id);
  free(ns35->location_path);
  free(ns35->session_token);
  free(ns35->product_string);
  memset(ns35, 0, sizeof(*ns35));
}

/* --- Parsing helpers --- */

static int gu_parse_usb_instance_id_ascii(const char *instance_id,
                                          uint16_t *out_vid, uint16_t *out_pid,
                                          int *out_is_interface) {
  const char *hw;
  const char *slash2;
  const char *p;
  int have_vid = 0;
  int have_pid = 0;
  int is_mi = 0;
  uint16_t vid = 0;
  uint16_t pid = 0;

  if (!instance_id || !gu_ascii_starts_with_ci_n(instance_id, "USB\\", 4)) {
    return 0;
  }
  hw = instance_id + 4;
  slash2 = strchr(hw, '\\');
  if (!slash2 || slash2 == hw || slash2[1] == '\0') {
    return 0;
  }
  if (strchr(slash2 + 1, '\\') != NULL) {
    return 0;
  }

  p = hw;
  while (p < slash2) {
    const char *amp = strchr(p, '&');
    size_t tlen;
    if (!amp || amp > slash2) {
      amp = slash2;
    }
    tlen = (size_t)(amp - p);
    if (tlen == 8 && gu_ascii_starts_with_ci_n(p, "VID_", 4)) {
      if (!gu_parse_hex_u16(p + 4, 4, &vid)) {
        return 0;
      }
      have_vid = 1;
    } else if (tlen == 8 && gu_ascii_starts_with_ci_n(p, "PID_", 4)) {
      if (!gu_parse_hex_u16(p + 4, 4, &pid)) {
        return 0;
      }
      have_pid = 1;
    } else if (tlen == 5 && gu_ascii_starts_with_ci_n(p, "MI_", 3)) {
      is_mi = 1;
    }
    p = (amp < slash2) ? (amp + 1) : slash2;
  }

  if (!have_vid || !have_pid) {
    return 0;
  }
  if (out_vid) {
    *out_vid = vid;
  }
  if (out_pid) {
    *out_pid = pid;
  }
  if (out_is_interface) {
    *out_is_interface = is_mi;
  }
  return 1;
}

static int gu_is_update_volume_label(const char *label) {
  char *trimmed = gu_strdup_trimmed(label);
  int match = 0;
  if (!trimmed) {
    return 0;
  }
  if (gu_ascii_eq_ci(trimmed, "gulikit") ||
      gu_ascii_eq_ci(trimmed, "gulikit bt") ||
      gu_ascii_eq_ci(trimmed, "gulikitpc05") ||
      gu_ascii_eq_ci(trimmed, "gulikit dg3") ||
      (strlen(trimmed) > 8 &&
       gu_ascii_starts_with_ci_n(trimmed, "gulikit ", 8))) {
    match = 1;
  }
  free(trimmed);
  return match;
}

static void gu_add_interface_unique(GuUsbNode *node, GuUsbIface iface) {
  size_t i;
  GuUsbIface *next;
  size_t new_cap;
  for (i = 0; i < node->iface_count; i++) {
    if (node->interfaces[i].usb_class == iface.usb_class &&
        node->interfaces[i].usb_subclass == iface.usb_subclass &&
        node->interfaces[i].usb_protocol == iface.usb_protocol) {
      return;
    }
  }
  if (node->iface_count == node->iface_cap) {
    new_cap = node->iface_cap == 0 ? 4 : node->iface_cap * 2;
    next =
        (GuUsbIface *)realloc(node->interfaces, new_cap * sizeof(GuUsbIface));
    if (!next) {
      return;
    }
    node->interfaces = next;
    node->iface_cap = new_cap;
  }
  node->interfaces[node->iface_count++] = iface;
}

static void gu_parse_compat_ids_multi_sz(const WCHAR *multi_sz, size_t wchars,
                                         GuUsbNode *node) {
  size_t pos = 0;
  while (pos < wchars && multi_sz[pos] != L'\0') {
    char *entry = gu_wide_to_utf8(multi_sz + pos);
    size_t slen = wcslen(multi_sz + pos);
    if (entry && gu_ascii_starts_with_ci_n(entry, "USB\\Class_", 10)) {
      const char *cls = entry + 10;
      uint16_t c = 0;
      uint16_t sc = 0;
      uint16_t pr = 0;
      if (strlen(cls) >= 2 && gu_parse_hex_u16(cls, 2, &c)) {
        const char *sub_tag = cls + 2;
        if (gu_ascii_starts_with_ci_n(sub_tag, "&SubClass_", 10) &&
            strlen(sub_tag + 10) >= 2 &&
            gu_parse_hex_u16(sub_tag + 10, 2, &sc)) {
          const char *prot_tag = sub_tag + 12;
          if (gu_ascii_starts_with_ci_n(prot_tag, "&Prot_", 6) &&
              strlen(prot_tag + 6) >= 2 &&
              gu_parse_hex_u16(prot_tag + 6, 2, &pr)) {
            GuUsbIface iface;
            iface.usb_class = (uint8_t)c;
            iface.usb_subclass = (uint8_t)sc;
            iface.usb_protocol = (uint8_t)pr;
            gu_add_interface_unique(node, iface);
          }
        }
      }
    }
    free(entry);
    pos += slen + 1;
  }
}

static char *gu_setup_reg_string(HDEVINFO hdev, PSP_DEVINFO_DATA info,
                                 DWORD prop, int multi_sz_first) {
  DWORD reg_type = 0;
  DWORD needed = 0;
  BYTE *raw = NULL;
  char *result = NULL;
  size_t wchars;

  SetupDiGetDeviceRegistryPropertyW(hdev, info, prop, &reg_type, NULL, 0,
                                    &needed);
  if (needed < sizeof(WCHAR) || needed > 65536U) {
    return NULL;
  }
  raw = (BYTE *)calloc(1, needed + sizeof(WCHAR) * 2);
  if (!raw) {
    return NULL;
  }
  if (SetupDiGetDeviceRegistryPropertyW(hdev, info, prop, &reg_type, raw,
                                        needed, &needed)) {
    wchars = needed / sizeof(WCHAR);
    if (multi_sz_first && reg_type == REG_MULTI_SZ && wchars > 0) {
      result = gu_wide_to_utf8_trimmed((const WCHAR *)raw);
    } else if (!multi_sz_first &&
               (reg_type == REG_SZ || reg_type == REG_EXPAND_SZ) &&
               wchars > 0) {
      result = gu_wide_to_utf8_trimmed((const WCHAR *)raw);
    } else if (multi_sz_first && reg_type == REG_SZ && wchars > 0) {
      result = gu_wide_to_utf8_trimmed((const WCHAR *)raw);
    }
  }
  free(raw);
  return result;
}

static void gu_collect_compat_ids_devinst(DEVINST inst, GuUsbNode *node) {
  ULONG reg_type = 0;
  ULONG needed = 0;
  BYTE *raw;
  CONFIGRET cr;

  cr = CM_Get_DevNode_Registry_PropertyW(inst, CM_DRP_COMPATIBLEIDS, &reg_type,
                                         NULL, &needed, 0);
  if (cr != CR_BUFFER_SMALL || needed < sizeof(WCHAR) || needed > 65536U) {
    return;
  }
  raw = (BYTE *)calloc(1, needed + sizeof(WCHAR) * 2);
  if (!raw) {
    return;
  }
  if (CM_Get_DevNode_Registry_PropertyW(inst, CM_DRP_COMPATIBLEIDS, &reg_type,
                                        raw, &needed, 0) == CR_SUCCESS &&
      reg_type == REG_MULTI_SZ) {
    gu_parse_compat_ids_multi_sz((const WCHAR *)raw, needed / sizeof(WCHAR),
                                 node);
  }
  free(raw);
}

static void gu_collect_usb_interfaces(HDEVINFO hdev, PSP_DEVINFO_DATA info,
                                      GuUsbNode *node) {
  DWORD reg_type = 0;
  DWORD needed = 0;
  BYTE *raw = NULL;
  DEVINST child = 0;
  CONFIGRET cr;
  int hops = 0;

  SetupDiGetDeviceRegistryPropertyW(hdev, info, SPDRP_COMPATIBLEIDS, &reg_type,
                                    NULL, 0, &needed);
  if (needed >= sizeof(WCHAR) && needed <= 65536U) {
    raw = (BYTE *)calloc(1, needed + sizeof(WCHAR) * 2);
    if (raw) {
      if (SetupDiGetDeviceRegistryPropertyW(hdev, info, SPDRP_COMPATIBLEIDS,
                                            &reg_type, raw, needed, &needed) &&
          reg_type == REG_MULTI_SZ) {
        gu_parse_compat_ids_multi_sz((const WCHAR *)raw, needed / sizeof(WCHAR),
                                     node);
      }
      free(raw);
    }
  }

  /* Also inspect immediate child composite interface nodes (&MI_XX). */
  cr = CM_Get_Child(&child, info->DevInst, 0);
  while (cr == CR_SUCCESS && hops < 32) {
    DEVINST sibling = 0;
    gu_collect_compat_ids_devinst(child, node);
    cr = CM_Get_Sibling(&sibling, child, 0);
    child = sibling;
    hops++;
  }
}

static char *gu_make_session_token(HDEVINFO hdev, PSP_DEVINFO_DATA info) {
  char buf[96];
#ifdef DEVPROP_TYPE_FILETIME
  DEVPROPTYPE prop_type = 0;
  FILETIME arrival;
  DWORD required = 0;
  memset(&arrival, 0, sizeof(arrival));
  if (SetupDiGetDevicePropertyW(hdev, info, &GU_PKEY_LAST_ARRIVAL_DATE,
                                &prop_type, (PBYTE)&arrival,
                                (DWORD)sizeof(arrival), &required, 0) &&
      prop_type == DEVPROP_TYPE_FILETIME && required == sizeof(arrival)) {
    uint64_t stamp = ((uint64_t)arrival.dwHighDateTime << 32) |
                     (uint64_t)arrival.dwLowDateTime;
    snprintf(buf, sizeof(buf), "devinst:%08lx:arrival:%016llx",
             (unsigned long)info->DevInst, (unsigned long long)stamp);
    return gu_strdup_ascii(buf);
  }
#else
  (void)hdev;
#endif
  snprintf(buf, sizeof(buf), "devinst:%08lx", (unsigned long)info->DevInst);
  return gu_strdup_ascii(buf);
}

static char *gu_extract_descriptor_string(const BYTE *base, DWORD total,
                                          DWORD offset) {
  size_t max_len;
  size_t len = 0;
  char *tmp;
  char *trimmed;
  if (offset == 0 || offset >= total) {
    return NULL;
  }
  max_len = (size_t)(total - offset);
  while (len < max_len && base[offset + len] != '\0') {
    len++;
  }
  if (len == 0) {
    return NULL;
  }
  tmp = (char *)malloc(len + 1);
  if (!tmp) {
    return NULL;
  }
  memcpy(tmp, base + offset, len);
  tmp[len] = '\0';
  trimmed = gu_strdup_trimmed(tmp);
  free(tmp);
  return trimmed;
}

static int gu_query_storage_device(HANDLE handle, int *is_usb, char **vendor,
                                   char **product, char **revision) {
  STORAGE_PROPERTY_QUERY query;
  BYTE stack_buf[1024];
  DWORD returned = 0;
  const STORAGE_DEVICE_DESCRIPTOR *desc;

  memset(&query, 0, sizeof(query));
  query.PropertyId = StorageDeviceProperty;
  query.QueryType = PropertyStandardQuery;
  memset(stack_buf, 0, sizeof(stack_buf));

  if (!DeviceIoControl(handle, IOCTL_STORAGE_QUERY_PROPERTY, &query,
                       (DWORD)sizeof(query), stack_buf,
                       (DWORD)sizeof(stack_buf), &returned, NULL)) {
    return 0;
  }
  if (returned < sizeof(STORAGE_DEVICE_DESCRIPTOR)) {
    return 0;
  }
  desc = (const STORAGE_DEVICE_DESCRIPTOR *)stack_buf;
  if (is_usb) {
    *is_usb = (desc->BusType == BusTypeUsb) ? 1 : 0;
  }
  if (vendor) {
    *vendor =
        gu_extract_descriptor_string(stack_buf, returned, desc->VendorIdOffset);
  }
  if (product) {
    *product = gu_extract_descriptor_string(stack_buf, returned,
                                            desc->ProductIdOffset);
  }
  if (revision) {
    *revision = gu_extract_descriptor_string(stack_buf, returned,
                                             desc->ProductRevisionOffset);
  }
  return 1;
}

static int gu_query_device_number(HANDLE handle, DWORD *out_device_number) {
  STORAGE_DEVICE_NUMBER sdn;
  DWORD returned = 0;
  memset(&sdn, 0, sizeof(sdn));
  if (!DeviceIoControl(handle, IOCTL_STORAGE_GET_DEVICE_NUMBER, NULL, 0, &sdn,
                       (DWORD)sizeof(sdn), &returned, NULL)) {
    return 0;
  }
  if (sdn.DeviceType != FILE_DEVICE_DISK) {
    return 0;
  }
  *out_device_number = sdn.DeviceNumber;
  return 1;
}

static void gu_collect_removable_volumes(GuVolumeInfo **out_vols,
                                         size_t *out_count) {
  DWORD needed = GetLogicalDriveStringsW(0, NULL);
  WCHAR *drives = NULL;
  WCHAR *cur;
  GuVolumeInfo *vols = NULL;
  size_t count = 0;
  size_t cap = 0;

  *out_vols = NULL;
  *out_count = 0;
  if (needed == 0 || needed > 32768U) {
    return;
  }
  drives = (WCHAR *)calloc((size_t)needed + 2, sizeof(WCHAR));
  if (!drives) {
    return;
  }
  if (GetLogicalDriveStringsW(needed + 1, drives) == 0) {
    free(drives);
    return;
  }

  for (cur = drives; *cur != L'\0'; cur += wcslen(cur) + 1) {
    WCHAR vol_dev[16];
    WCHAR vol_label[260];
    WCHAR fs_name[64];
    DWORD fs_flags = 0;
    HANDLE vh;
    DWORD dev_num = 0;
    int is_usb = 0;
    int writable = 0;
    DWORD ignored = 0;
    GuVolumeInfo info;
    GuVolumeInfo *next;
    size_t new_cap;

    if (GetDriveTypeW(cur) != DRIVE_REMOVABLE) {
      continue;
    }
    if (cur[0] == L'\0' || cur[1] != L':') {
      continue;
    }
    memset(vol_dev, 0, sizeof(vol_dev));
    vol_dev[0] = L'\\';
    vol_dev[1] = L'\\';
    vol_dev[2] = L'.';
    vol_dev[3] = L'\\';
    vol_dev[4] = cur[0];
    vol_dev[5] = L':';
    vol_dev[6] = L'\0';

    vh = CreateFileW(vol_dev, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                     OPEN_EXISTING, 0, NULL);
    if (vh == INVALID_HANDLE_VALUE) {
      continue;
    }
    if (!gu_query_device_number(vh, &dev_num) ||
        !gu_query_storage_device(vh, &is_usb, NULL, NULL, NULL) || !is_usb) {
      CloseHandle(vh);
      continue;
    }

    memset(vol_label, 0, sizeof(vol_label));
    memset(fs_name, 0, sizeof(fs_name));
    if (!GetVolumeInformationW(cur, vol_label, 259, NULL, NULL, &fs_flags,
                               fs_name, 63)) {
      CloseHandle(vh);
      continue;
    }
    writable = ((fs_flags & FILE_READ_ONLY_VOLUME) == 0) ? 1 : 0;
    if (writable && !DeviceIoControl(vh, IOCTL_DISK_IS_WRITABLE, NULL, 0, NULL,
                                     0, &ignored, NULL)) {
      if (GetLastError() == ERROR_WRITE_PROTECT) {
        writable = 0;
      }
    }
    CloseHandle(vh);

    memset(&info, 0, sizeof(info));
    info.device_number = dev_num;
    info.mount_point = gu_wide_to_utf8(cur);
    info.fs_type = gu_wide_to_utf8_trimmed(fs_name);
    info.label = gu_wide_to_utf8_trimmed(vol_label);
    info.writable = writable;
    info.attached = 0;

    if (count == cap) {
      new_cap = cap == 0 ? 4 : cap * 2;
      next = (GuVolumeInfo *)realloc(vols, new_cap * sizeof(GuVolumeInfo));
      if (!next) {
        gu_free_volume_contents(&info);
        break;
      }
      vols = next;
      cap = new_cap;
    }
    vols[count++] = info;
  }

  free(drives);
  *out_vols = vols;
  *out_count = count;
}

static void gu_append_volume_copy(GuStorageInfo *st, const GuVolumeInfo *src) {
  GuVolumeInfo *next;
  GuVolumeInfo copy;
  size_t new_cap;
  memset(&copy, 0, sizeof(copy));
  copy.device_number = src->device_number;
  copy.mount_point = gu_strdup_ascii(src->mount_point);
  copy.fs_type = gu_strdup_ascii(src->fs_type);
  copy.label = gu_strdup_ascii(src->label);
  copy.writable = src->writable;
  copy.attached = 1;
  if (st->volume_count == st->volume_cap) {
    new_cap = st->volume_cap == 0 ? 2 : st->volume_cap * 2;
    next = (GuVolumeInfo *)realloc(st->volumes, new_cap * sizeof(GuVolumeInfo));
    if (!next) {
      gu_free_volume_contents(&copy);
      return;
    }
    st->volumes = next;
    st->volume_cap = new_cap;
  }
  st->volumes[st->volume_count++] = copy;
}

static GuUsbNode *gu_find_usb_ancestor(DEVINST start, GuUsbNode *nodes,
                                       size_t node_count) {
  DEVINST cur = start;
  int hops = 0;
  while (hops < 16) {
    DEVINST parent = 0;
    WCHAR id_buf[512];
    size_t i;
    if (CM_Get_Parent(&parent, cur, 0) != CR_SUCCESS) {
      return NULL;
    }
    memset(id_buf, 0, sizeof(id_buf));
    if (CM_Get_Device_IDW(parent, id_buf, 511, 0) == CR_SUCCESS) {
      for (i = 0; i < node_count; i++) {
        if (gu_wide_eq_ci(nodes[i].instance_id_w, id_buf)) {
          return &nodes[i];
        }
      }
    }
    cur = parent;
    hops++;
  }
  return NULL;
}

static int gu_append_storage(GuUsbNode *node, const GuStorageInfo *st) {
  GuStorageInfo *next;
  size_t new_cap;
  if (node->storage_count == node->storage_cap) {
    new_cap = node->storage_cap == 0 ? 2 : node->storage_cap * 2;
    next = (GuStorageInfo *)realloc(node->storage,
                                    new_cap * sizeof(GuStorageInfo));
    if (!next) {
      return 0;
    }
    node->storage = next;
    node->storage_cap = new_cap;
  }
  node->storage[node->storage_count++] = *st;
  return 1;
}

/* --- Live enumeration entry point --- */

char *gu_win_enumerate_json(void) {
  DWORD old_error_mode = 0;
  GuUsbNode *nodes = NULL;
  size_t node_count = 0;
  size_t node_cap = 0;
  GuNs35Info *ns35_list = NULL;
  size_t ns35_count = 0;
  size_t ns35_cap = 0;
  GuVolumeInfo *vols = NULL;
  size_t vol_count = 0;
  GuStrList errors;
  HDEVINFO husb = INVALID_HANDLE_VALUE;
  HDEVINFO hdisk = INVALID_HANDLE_VALUE;
  GuBuf json;
  size_t i;
  size_t j;
  size_t k;

  memset(&errors, 0, sizeof(errors));
  memset(&json, 0, sizeof(json));
  SetThreadErrorMode(SEM_FAILCRITICALERRORS, &old_error_mode);

  gu_collect_removable_volumes(&vols, &vol_count);

  husb = SetupDiGetClassDevsW(NULL, L"USB", NULL,
                              DIGCF_ALLCLASSES | DIGCF_PRESENT);
  if (husb == INVALID_HANDLE_VALUE) {
    char msg[128];
    snprintf(msg, sizeof(msg), "USB PnP enumeration failed (win32=%lu)",
             (unsigned long)GetLastError());
    gu_strlist_push_copy(&errors, msg);
  } else {
    DWORD idx = 0;
    SP_DEVINFO_DATA dev_info;
    memset(&dev_info, 0, sizeof(dev_info));
    dev_info.cbSize = (DWORD)sizeof(dev_info);
    while (SetupDiEnumDeviceInfo(husb, idx++, &dev_info)) {
      WCHAR id_buf[512];
      DWORD id_len = 0;
      char *id_utf8 = NULL;
      uint16_t vid = 0;
      uint16_t pid = 0;
      int is_mi = 0;
      ULONG dn_status = 0;
      ULONG dn_problem = 0;
      CONFIGRET cr;
      GuUsbNode node;
      GuUsbNode *next;
      size_t new_cap;

      memset(id_buf, 0, sizeof(id_buf));
      if (!SetupDiGetDeviceInstanceIdW(husb, &dev_info, id_buf, 511, &id_len)) {
        continue;
      }
      id_utf8 = gu_wide_to_utf8(id_buf);
      if (!id_utf8 ||
          !gu_parse_usb_instance_id_ascii(id_utf8, &vid, &pid, &is_mi) ||
          is_mi) {
        free(id_utf8);
        continue;
      }

      memset(&node, 0, sizeof(node));
      node.instance_id = id_utf8;
      node.instance_id_w =
          (WCHAR *)malloc((wcslen(id_buf) + 1) * sizeof(WCHAR));
      if (node.instance_id_w) {
        memcpy(node.instance_id_w, id_buf,
               (wcslen(id_buf) + 1) * sizeof(WCHAR));
      }
      node.location_path =
          gu_setup_reg_string(husb, &dev_info, SPDRP_LOCATION_PATHS, 1);
      if (!node.location_path) {
        node.location_path =
            gu_setup_reg_string(husb, &dev_info, SPDRP_LOCATION_INFORMATION, 0);
      }
      node.session_token = gu_make_session_token(husb, &dev_info);
      node.manufacturer = gu_setup_reg_string(husb, &dev_info, SPDRP_MFG, 0);
      node.product =
          gu_setup_reg_string(husb, &dev_info, SPDRP_FRIENDLYNAME, 0);
      if (!node.product) {
        node.product =
            gu_setup_reg_string(husb, &dev_info, SPDRP_DEVICEDESC, 0);
      }
      node.vendor = vid;
      node.product_id = pid;

      cr = CM_Get_DevNode_Status(&dn_status, &dn_problem, dev_info.DevInst, 0);
      node.configured =
          (cr == CR_SUCCESS && dn_problem == 0 && (dn_status & DN_STARTED) != 0)
              ? 1
              : 0;

      gu_collect_usb_interfaces(husb, &dev_info, &node);

      if ((vid == 0x343cU && pid == 0x0000U) ||
          (vid == 0x1f29U && pid == 0x0000U)) {
        GuNs35Info ns35;
        GuNs35Info *ns_next;
        size_t ns_cap;
        memset(&ns35, 0, sizeof(ns35));
        ns35.instance_id = gu_strdup_ascii(node.instance_id);
        ns35.location_path = gu_strdup_ascii(node.location_path);
        ns35.session_token = gu_strdup_ascii(node.session_token);
        ns35.vendor = vid;
        ns35.product = pid;
        ns35.product_string = gu_strdup_ascii(node.product);
        if (ns35_count == ns35_cap) {
          ns_cap = ns35_cap == 0 ? 2 : ns35_cap * 2;
          ns_next =
              (GuNs35Info *)realloc(ns35_list, ns_cap * sizeof(GuNs35Info));
          if (ns_next) {
            ns35_list = ns_next;
            ns35_cap = ns_cap;
          } else {
            gu_free_ns35_contents(&ns35);
          }
        }
        if (ns35_count < ns35_cap) {
          ns35_list[ns35_count++] = ns35;
        }
      }

      if (node_count == node_cap) {
        new_cap = node_cap == 0 ? 16 : node_cap * 2;
        next = (GuUsbNode *)realloc(nodes, new_cap * sizeof(GuUsbNode));
        if (!next) {
          gu_free_usb_node_contents(&node);
          gu_strlist_push_copy(&errors, "Out of memory during USB enumeration");
          break;
        }
        nodes = next;
        node_cap = new_cap;
      }
      nodes[node_count++] = node;
    }
    SetupDiDestroyDeviceInfoList(husb);
  }

  hdisk = SetupDiGetClassDevsW(&GU_GUID_DEVINTERFACE_DISK, NULL, NULL,
                               DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
  if (hdisk == INVALID_HANDLE_VALUE) {
    char msg[128];
    snprintf(msg, sizeof(msg), "Disk interface enumeration failed (win32=%lu)",
             (unsigned long)GetLastError());
    gu_strlist_push_copy(&errors, msg);
  } else {
    DWORD idx = 0;
    SP_DEVICE_INTERFACE_DATA if_data;
    memset(&if_data, 0, sizeof(if_data));
    if_data.cbSize = (DWORD)sizeof(if_data);
    while (SetupDiEnumDeviceInterfaces(hdisk, NULL, &GU_GUID_DEVINTERFACE_DISK,
                                       idx++, &if_data)) {
      DWORD detail_size = 0;
      SP_DEVICE_INTERFACE_DETAIL_DATA_W *detail = NULL;
      SP_DEVINFO_DATA dev_info;
      GuUsbNode *parent;
      HANDLE dh;
      DWORD dev_num = 0;
      int is_usb = 0;
      int has_media = 0;
      DWORD ignored = 0;
      GuStorageInfo st;
      char name_buf[64];

      SetupDiGetDeviceInterfaceDetailW(hdisk, &if_data, NULL, 0, &detail_size,
                                       NULL);
      if (detail_size < sizeof(SP_DEVICE_INTERFACE_DETAIL_DATA_W) ||
          detail_size > 16384U) {
        continue;
      }
      detail = (SP_DEVICE_INTERFACE_DETAIL_DATA_W *)calloc(1, detail_size);
      if (!detail) {
        continue;
      }
      detail->cbSize = (DWORD)sizeof(SP_DEVICE_INTERFACE_DETAIL_DATA_W);
      memset(&dev_info, 0, sizeof(dev_info));
      dev_info.cbSize = (DWORD)sizeof(dev_info);
      if (!SetupDiGetDeviceInterfaceDetailW(hdisk, &if_data, detail,
                                            detail_size, NULL, &dev_info)) {
        free(detail);
        continue;
      }

      parent = gu_find_usb_ancestor(dev_info.DevInst, nodes, node_count);
      if (!parent) {
        free(detail);
        continue;
      }

      dh =
          CreateFileW(detail->DevicePath, 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
                      NULL, OPEN_EXISTING, 0, NULL);
      if (dh == INVALID_HANDLE_VALUE) {
        char msg[160];
        snprintf(msg, sizeof(msg),
                 "Failed to query USB disk interface (win32=%lu)",
                 (unsigned long)GetLastError());
        gu_strlist_push_copy(&parent->incomplete, msg);
        free(detail);
        continue;
      }

      memset(&st, 0, sizeof(st));
      st.device_path = gu_wide_to_utf8(detail->DevicePath);
      if (gu_query_storage_device(dh, &is_usb, &st.vendor, &st.product,
                                  &st.revision) &&
          is_usb) {
        if (gu_query_device_number(dh, &dev_num)) {
          st.device_number = dev_num;
          snprintf(name_buf, sizeof(name_buf), "\\\\.\\PhysicalDrive%lu",
                   (unsigned long)dev_num);
          st.device_name = gu_strdup_ascii(name_buf);
          for (j = 0; j < vol_count; j++) {
            if (vols[j].device_number == dev_num) {
              vols[j].attached = 1;
              gu_append_volume_copy(&st, &vols[j]);
            }
          }
        } else {
          st.device_name = gu_strdup_ascii(st.device_path);
        }
        if (!DeviceIoControl(dh, IOCTL_DISK_IS_WRITABLE, NULL, 0, NULL, 0,
                             &ignored, NULL) &&
            GetLastError() == ERROR_WRITE_PROTECT) {
          st.read_only = 1;
        }
        if (DeviceIoControl(dh, IOCTL_STORAGE_CHECK_VERIFY2, NULL, 0, NULL, 0,
                            &ignored, NULL)) {
          has_media = 1;
        }
        st.has_disk_node = (has_media || st.volume_count > 0) ? 1 : 0;
        if (!gu_append_storage(parent, &st)) {
          gu_free_storage_contents(&st);
          gu_strlist_push_copy(&parent->incomplete,
                               "Out of memory recording USB storage device");
        }
      } else {
        gu_free_storage_contents(&st);
      }

      CloseHandle(dh);
      free(detail);
    }
    SetupDiDestroyDeviceInfoList(hdisk);
  }

  for (j = 0; j < vol_count; j++) {
    if (!vols[j].attached && gu_is_update_volume_label(vols[j].label)) {
      char msg[192];
      snprintf(msg, sizeof(msg),
               "GuliKit volume %s has no correlated USB parent device",
               vols[j].mount_point ? vols[j].mount_point : "(unknown)");
      gu_strlist_push_copy(&errors, msg);
    }
  }

  gu_buf_append(&json, "{\"observations\":[");
  for (i = 0; i < node_count; i++) {
    const GuUsbNode *n = &nodes[i];
    if (i > 0) {
      gu_buf_append(&json, ",");
    }
    gu_buf_append(&json, "{\"instance_id\":");
    gu_buf_append_json_str(&json, n->instance_id);
    gu_buf_append(&json, ",\"location_path\":");
    gu_buf_append_json_str(&json, n->location_path);
    gu_buf_append(&json, ",\"session_token\":");
    gu_buf_append_json_str(&json, n->session_token);
    gu_buf_append(&json, ",\"manufacturer\":");
    gu_buf_append_json_str(&json, n->manufacturer);
    gu_buf_append(&json, ",\"product\":");
    gu_buf_append_json_str(&json, n->product);
    gu_buf_append(&json, n->configured ? ",\"configured\":true"
                                       : ",\"configured\":false");
    gu_buf_append(&json, ",\"interfaces\":[");
    for (j = 0; j < n->iface_count; j++) {
      if (j > 0) {
        gu_buf_append(&json, ",");
      }
      gu_buf_append(&json, "{\"class\":");
      gu_buf_append_u64(&json, n->interfaces[j].usb_class);
      gu_buf_append(&json, ",\"subclass\":");
      gu_buf_append_u64(&json, n->interfaces[j].usb_subclass);
      gu_buf_append(&json, ",\"protocol\":");
      gu_buf_append_u64(&json, n->interfaces[j].usb_protocol);
      gu_buf_append(&json, "}");
    }
    gu_buf_append(&json, "],\"storage_devices\":[");
    for (j = 0; j < n->storage_count; j++) {
      const GuStorageInfo *st = &n->storage[j];
      if (j > 0) {
        gu_buf_append(&json, ",");
      }
      gu_buf_append(&json, "{\"device_name\":");
      gu_buf_append_json_str(&json, st->device_name ? st->device_name : "");
      gu_buf_append(&json, ",\"device_path\":");
      gu_buf_append_json_str(&json, st->device_path);
      gu_buf_append(&json, ",\"vendor\":");
      gu_buf_append_json_str(&json, st->vendor);
      gu_buf_append(&json, ",\"product\":");
      gu_buf_append_json_str(&json, st->product);
      gu_buf_append(&json, ",\"revision\":");
      gu_buf_append_json_str(&json, st->revision);
      gu_buf_append(&json, st->has_disk_node ? ",\"has_disk_node\":true"
                                             : ",\"has_disk_node\":false");
      gu_buf_append(&json, st->read_only ? ",\"read_only\":true"
                                         : ",\"read_only\":false");
      gu_buf_append(&json, ",\"volumes\":[");
      for (k = 0; k < st->volume_count; k++) {
        const GuVolumeInfo *v = &st->volumes[k];
        if (k > 0) {
          gu_buf_append(&json, ",");
        }
        gu_buf_append(&json, "{\"mount_point\":");
        gu_buf_append_json_str(&json, v->mount_point ? v->mount_point : "");
        gu_buf_append(&json, ",\"fs_type\":");
        gu_buf_append_json_str(&json, v->fs_type);
        gu_buf_append(&json, ",\"label\":");
        gu_buf_append_json_str(&json, v->label);
        gu_buf_append(&json, v->writable ? ",\"writable\":true}"
                                         : ",\"writable\":false}");
      }
      gu_buf_append(&json, "]}");
    }
    gu_buf_append(&json, "],\"incomplete_reasons\":[");
    for (j = 0; j < n->incomplete.count; j++) {
      if (j > 0) {
        gu_buf_append(&json, ",");
      }
      gu_buf_append_json_str(&json, n->incomplete.items[j]);
    }
    gu_buf_append(&json, "]}");
  }

  gu_buf_append(&json, "],\"ns35_candidates\":[");
  for (i = 0; i < ns35_count; i++) {
    const GuNs35Info *ns = &ns35_list[i];
    if (i > 0) {
      gu_buf_append(&json, ",");
    }
    gu_buf_append(&json, "{\"instance_id\":");
    gu_buf_append_json_str(&json, ns->instance_id);
    gu_buf_append(&json, ",\"location_path\":");
    gu_buf_append_json_str(&json, ns->location_path);
    gu_buf_append(&json, ",\"session_token\":");
    gu_buf_append_json_str(&json, ns->session_token);
    gu_buf_append(&json, ",\"vendor\":");
    gu_buf_append_u64(&json, ns->vendor);
    gu_buf_append(&json, ",\"product\":");
    gu_buf_append_u64(&json, ns->product);
    gu_buf_append(&json, ",\"product_string\":");
    gu_buf_append_json_str(&json, ns->product_string);
    gu_buf_append(&json, "}");
  }

  gu_buf_append(&json, "],\"errors\":[");
  for (i = 0; i < errors.count; i++) {
    if (i > 0) {
      gu_buf_append(&json, ",");
    }
    gu_buf_append_json_str(&json, errors.items[i]);
  }
  gu_buf_append(&json, "]}");

  for (i = 0; i < node_count; i++) {
    gu_free_usb_node_contents(&nodes[i]);
  }
  free(nodes);
  for (i = 0; i < ns35_count; i++) {
    gu_free_ns35_contents(&ns35_list[i]);
  }
  free(ns35_list);
  for (i = 0; i < vol_count; i++) {
    gu_free_volume_contents(&vols[i]);
  }
  free(vols);
  gu_strlist_free(&errors);
  SetThreadErrorMode(old_error_mode, NULL);

  if (json.oom) {
    gu_buf_free(&json);
    return NULL;
  }
  return json.data;
}

void gu_win_free(void *value) { free(value); }

/* --- Bluetooth SCSI pass-through (IOCTL_SCSI_PASS_THROUGH_DIRECT) --- */

typedef struct {
  HANDLE handle;
  DWORD alignment_mask;
} GuWinScsiHandle;

typedef struct {
  SCSI_PASS_THROUGH_DIRECT sptd;
  ULONG filler;
  UCHAR sense[32];
} GuSptdWithSense;

static DWORD gu_query_alignment_mask(HANDLE handle) {
  STORAGE_PROPERTY_QUERY query;
  STORAGE_ADAPTER_DESCRIPTOR desc;
  DWORD returned = 0;
  memset(&query, 0, sizeof(query));
  query.PropertyId = StorageAdapterProperty;
  query.QueryType = PropertyStandardQuery;
  memset(&desc, 0, sizeof(desc));
  if (DeviceIoControl(handle, IOCTL_STORAGE_QUERY_PROPERTY, &query,
                      (DWORD)sizeof(query), &desc, (DWORD)sizeof(desc),
                      &returned, NULL) &&
      returned >=
          offsetof(STORAGE_ADAPTER_DESCRIPTOR, AlignmentMask) + sizeof(DWORD)) {
    if (desc.AlignmentMask <= 4095U) {
      return desc.AlignmentMask;
    }
  }
  return 7U;
}

void *gu_win_scsi_open(const char *device_path_utf8, char *error_buf,
                       size_t error_cap, uint32_t *win32_error) {
  WCHAR *wide_path;
  HANDLE h;
  GuWinScsiHandle *out;

  if (win32_error) {
    *win32_error = 0;
  }
  if (!device_path_utf8 || device_path_utf8[0] == '\0') {
    gu_set_error(error_buf, error_cap, "Missing SCSI device path");
    return NULL;
  }
  wide_path = gu_utf8_to_wide(device_path_utf8);
  if (!wide_path) {
    gu_set_error(error_buf, error_cap, "Invalid UTF-8 SCSI device path");
    return NULL;
  }
  h = CreateFileW(wide_path, GENERIC_READ | GENERIC_WRITE,
                  FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0,
                  NULL);
  free(wide_path);
  if (h == INVALID_HANDLE_VALUE) {
    DWORD err = GetLastError();
    char msg[320];
    if (win32_error) {
      *win32_error = (uint32_t)err;
    }
    if (err == ERROR_ACCESS_DENIED) {
      snprintf(msg, sizeof(msg),
               "Access denied opening Bluetooth SCSI device %s (win32=%lu). "
               "Run the updater as Administrator when Windows restricts raw "
               "SCSI pass-through access.",
               device_path_utf8, (unsigned long)err);
    } else {
      snprintf(msg, sizeof(msg),
               "Failed to open Bluetooth SCSI device %s (win32=%lu)",
               device_path_utf8, (unsigned long)err);
    }
    gu_set_error(error_buf, error_cap, msg);
    return NULL;
  }

  out = (GuWinScsiHandle *)calloc(1, sizeof(*out));
  if (!out) {
    CloseHandle(h);
    gu_set_error(error_buf, error_cap, "Out of memory allocating SCSI handle");
    return NULL;
  }
  out->handle = h;
  out->alignment_mask = gu_query_alignment_mask(h);
  return out;
}

int gu_win_scsi_transfer(void *context, const uint8_t *cdb, uint8_t cdb_len,
                         int data_in, uint8_t *data_buf, uint32_t data_len,
                         uint32_t timeout_secs, uint8_t *scsi_status,
                         uint32_t *actual_len, uint8_t *sense_buf,
                         uint8_t sense_cap, uint8_t *sense_len, char *error_buf,
                         size_t error_cap, uint32_t *win32_error) {
  GuWinScsiHandle *h = (GuWinScsiHandle *)context;
  GuSptdWithSense req;
  BYTE *raw_bounce = NULL;
  BYTE *aligned_buf = NULL;
  DWORD bytes_returned = 0;
  UCHAR req_sense_cap;
  BOOL ok;

  if (scsi_status) {
    *scsi_status = 0xFFU;
  }
  if (actual_len) {
    *actual_len = 0;
  }
  if (sense_len) {
    *sense_len = 0;
  }
  if (win32_error) {
    *win32_error = 0;
  }
  if (!h || h->handle == INVALID_HANDLE_VALUE) {
    gu_set_error(error_buf, error_cap, "SCSI device handle is closed");
    return -1;
  }
  if (!cdb || cdb_len == 0 || cdb_len > 16) {
    gu_set_error(error_buf, error_cap, "Invalid SCSI CDB length");
    return -1;
  }
  if (data_len > 0 && !data_buf) {
    gu_set_error(error_buf, error_cap, "Missing SCSI data buffer");
    return -1;
  }

  if (data_len > 0) {
    size_t align = (size_t)h->alignment_mask + 1U;
    size_t alloc_size;
    uintptr_t addr;
    if (align < 8U || (align & (align - 1U)) != 0U) {
      align = 8U;
    }
    if ((size_t)data_len > SIZE_MAX - align) {
      gu_set_error(error_buf, error_cap, "SCSI buffer allocation overflow");
      return -1;
    }
    alloc_size = (size_t)data_len + align;
    raw_bounce = (BYTE *)calloc(1, alloc_size);
    if (!raw_bounce) {
      gu_set_error(error_buf, error_cap,
                   "Out of memory allocating SCSI buffer");
      return -1;
    }
    addr = (uintptr_t)raw_bounce;
    addr = (addr + (align - 1U)) & ~(align - 1U);
    aligned_buf = (BYTE *)addr;
    if (!data_in) {
      memcpy(aligned_buf, data_buf, data_len);
    }
  }

  req_sense_cap = (sense_cap < 32U) ? sense_cap : 32U;
  memset(&req, 0, sizeof(req));
  req.sptd.Length = (USHORT)sizeof(SCSI_PASS_THROUGH_DIRECT);
  req.sptd.TargetId = 1;
  req.sptd.Lun = 0;
  req.sptd.CdbLength = cdb_len;
  req.sptd.SenseInfoLength = req_sense_cap;
  req.sptd.DataIn = data_in ? SCSI_IOCTL_DATA_IN : SCSI_IOCTL_DATA_OUT;
  req.sptd.DataTransferLength = data_len;
  req.sptd.TimeOutValue = timeout_secs > 0 ? timeout_secs : 5U;
  req.sptd.DataBuffer = aligned_buf;
  req.sptd.SenseInfoOffset = (ULONG)offsetof(GuSptdWithSense, sense);
  memcpy(req.sptd.Cdb, cdb, cdb_len);

  ok = DeviceIoControl(h->handle, IOCTL_SCSI_PASS_THROUGH_DIRECT, &req,
                       (DWORD)sizeof(req), &req, (DWORD)sizeof(req),
                       &bytes_returned, NULL);
  if (!ok) {
    DWORD err = GetLastError();
    char msg[192];
    if (win32_error) {
      *win32_error = (uint32_t)err;
    }
    snprintf(msg, sizeof(msg),
             "IOCTL_SCSI_PASS_THROUGH_DIRECT failed for opcode 0x%02x "
             "(win32=%lu)",
             (unsigned int)cdb[0], (unsigned long)err);
    gu_set_error(error_buf, error_cap, msg);
    free(raw_bounce);
    return -1;
  }

  if (req.sptd.DataTransferLength > data_len) {
    gu_set_error(error_buf, error_cap,
                 "SCSI pass-through returned length exceeding buffer");
    free(raw_bounce);
    return -1;
  }

  if (data_in && req.sptd.DataTransferLength > 0 && aligned_buf) {
    memcpy(data_buf, aligned_buf, req.sptd.DataTransferLength);
  }
  free(raw_bounce);

  if (scsi_status) {
    *scsi_status = req.sptd.ScsiStatus;
  }
  if (actual_len) {
    *actual_len = req.sptd.DataTransferLength;
  }
  if (req.sptd.ScsiStatus != 0 && sense_buf && req_sense_cap > 0) {
    memcpy(sense_buf, req.sense, req_sense_cap);
    if (sense_len) {
      *sense_len = req_sense_cap;
    }
  }
  return 0;
}

void gu_win_scsi_close(void *context) {
  GuWinScsiHandle *h = (GuWinScsiHandle *)context;
  if (!h) {
    return;
  }
  if (h->handle != INVALID_HANDLE_VALUE) {
    CloseHandle(h->handle);
    h->handle = INVALID_HANDLE_VALUE;
  }
  free(h);
}

/* --- NS35 Switch 2 Dock dynamic WinUSB EP0 control-transfer bridge --- */

typedef PVOID GU_WINUSB_HANDLE;

#pragma pack(push, 1)
typedef struct {
  UCHAR RequestType;
  UCHAR Request;
  USHORT Value;
  USHORT Index;
  USHORT Length;
} GU_WINUSB_SETUP_PACKET;
#pragma pack(pop)

typedef BOOL(WINAPI *GuWinUsbInitFn)(HANDLE, GU_WINUSB_HANDLE *);
typedef BOOL(WINAPI *GuWinUsbControlTransferFn)(GU_WINUSB_HANDLE,
                                                GU_WINUSB_SETUP_PACKET, PUCHAR,
                                                ULONG, PULONG, LPOVERLAPPED);
typedef BOOL(WINAPI *GuWinUsbFreeFn)(GU_WINUSB_HANDLE);
typedef BOOL(WINAPI *GuWinUsbGetOverlappedResultFn)(GU_WINUSB_HANDLE,
                                                    LPOVERLAPPED, LPDWORD,
                                                    BOOL);

typedef struct {
  HMODULE winusb_dll;
  HANDLE dev;
  GU_WINUSB_HANDLE winusb;
  GuWinUsbInitFn fn_init;
  GuWinUsbControlTransferFn fn_control;
  GuWinUsbFreeFn fn_free;
  GuWinUsbGetOverlappedResultFn fn_get_overlapped;
} GuWinNs35Handle;

static int gu_classify_win32_ns35_error(DWORD err) {
  if (err == ERROR_SUCCESS) {
    return 0;
  }
  if (err == ERROR_SEM_TIMEOUT || err == WAIT_TIMEOUT || err == ERROR_TIMEOUT) {
    return 1;
  }
  if (err == ERROR_DEVICE_NOT_CONNECTED || err == ERROR_GEN_FAILURE ||
      err == ERROR_NO_SUCH_DEVICE || err == ERROR_DEV_NOT_EXIST ||
      err == ERROR_NOT_READY || err == ERROR_FILE_NOT_FOUND ||
      err == ERROR_OPERATION_ABORTED) {
    return 2;
  }
  if (err == USBD_STATUS_STALL_PID || err == ERROR_PIPE_NOT_CONNECTED) {
    return 3;
  }
  return 4;
}

static int gu_parse_guid_w(const WCHAR *s, GUID *out) {
  /* Expects "{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}". */
  size_t i;
  uint32_t d1 = 0;
  uint16_t d2 = 0;
  uint16_t d3 = 0;
  uint8_t d4[8];
  static const size_t d4_pos[8] = {19, 21, 24, 26, 28, 30, 32, 34};

  if (!s || wcslen(s) < 38 || s[0] != L'{' || s[9] != L'-' || s[14] != L'-' ||
      s[18] != L'-' || s[23] != L'-' || s[37] != L'}') {
    return 0;
  }
  for (i = 0; i < 8; i++) {
    int v = (s[1 + i] <= 127) ? gu_hex_val((unsigned char)s[1 + i]) : -1;
    if (v < 0) {
      return 0;
    }
    d1 = (d1 << 4) | (uint32_t)v;
  }
  for (i = 0; i < 4; i++) {
    int v = (s[10 + i] <= 127) ? gu_hex_val((unsigned char)s[10 + i]) : -1;
    if (v < 0) {
      return 0;
    }
    d2 = (uint16_t)((d2 << 4) | (uint16_t)v);
  }
  for (i = 0; i < 4; i++) {
    int v = (s[15 + i] <= 127) ? gu_hex_val((unsigned char)s[15 + i]) : -1;
    if (v < 0) {
      return 0;
    }
    d3 = (uint16_t)((d3 << 4) | (uint16_t)v);
  }
  for (i = 0; i < 8; i++) {
    size_t pos = d4_pos[i];
    int hi = (s[pos] <= 127) ? gu_hex_val((unsigned char)s[pos]) : -1;
    int lo = (s[pos + 1] <= 127) ? gu_hex_val((unsigned char)s[pos + 1]) : -1;
    if (hi < 0 || lo < 0) {
      return 0;
    }
    d4[i] = (uint8_t)((hi << 4) | lo);
  }
  memset(out, 0, sizeof(*out));
  out->Data1 = d1;
  out->Data2 = d2;
  out->Data3 = d3;
  memcpy(out->Data4, d4, 8);
  return 1;
}

static int gu_try_open_winusb_for_guid(const GUID *iface_guid,
                                       const WCHAR *target_instance_w,
                                       GuWinNs35Handle *h, DWORD *last_err) {
  HDEVINFO hdev = SetupDiGetClassDevsW(iface_guid, NULL, NULL,
                                       DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
  DWORD idx = 0;
  SP_DEVICE_INTERFACE_DATA if_data;

  if (hdev == INVALID_HANDLE_VALUE) {
    return 0;
  }
  memset(&if_data, 0, sizeof(if_data));
  if_data.cbSize = (DWORD)sizeof(if_data);
  while (SetupDiEnumDeviceInterfaces(hdev, NULL, iface_guid, idx++, &if_data)) {
    DWORD detail_size = 0;
    SP_DEVICE_INTERFACE_DETAIL_DATA_W *detail = NULL;
    SP_DEVINFO_DATA dev_info;
    WCHAR id_buf[512];
    DWORD id_len = 0;
    HANDLE dev;
    GU_WINUSB_HANDLE winusb = NULL;

    SetupDiGetDeviceInterfaceDetailW(hdev, &if_data, NULL, 0, &detail_size,
                                     NULL);
    if (detail_size < sizeof(SP_DEVICE_INTERFACE_DETAIL_DATA_W) ||
        detail_size > 16384U) {
      continue;
    }
    detail = (SP_DEVICE_INTERFACE_DETAIL_DATA_W *)calloc(1, detail_size);
    if (!detail) {
      continue;
    }
    detail->cbSize = (DWORD)sizeof(SP_DEVICE_INTERFACE_DETAIL_DATA_W);
    memset(&dev_info, 0, sizeof(dev_info));
    dev_info.cbSize = (DWORD)sizeof(dev_info);
    if (!SetupDiGetDeviceInterfaceDetailW(hdev, &if_data, detail, detail_size,
                                          NULL, &dev_info)) {
      free(detail);
      continue;
    }
    memset(id_buf, 0, sizeof(id_buf));
    if (!SetupDiGetDeviceInstanceIdW(hdev, &dev_info, id_buf, 511, &id_len) ||
        !gu_wide_eq_ci(id_buf, target_instance_w)) {
      free(detail);
      continue;
    }

    dev = CreateFileW(detail->DevicePath, GENERIC_READ | GENERIC_WRITE,
                      FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                      FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED, NULL);
    free(detail);
    if (dev == INVALID_HANDLE_VALUE) {
      *last_err = GetLastError();
      continue;
    }
    if (h->fn_init(dev, &winusb)) {
      h->dev = dev;
      h->winusb = winusb;
      SetupDiDestroyDeviceInfoList(hdev);
      return 1;
    }
    *last_err = GetLastError();
    CloseHandle(dev);
  }
  SetupDiDestroyDeviceInfoList(hdev);
  return 0;
}

static int gu_try_open_custom_winusb_guids(const WCHAR *target_instance_w,
                                           GuWinNs35Handle *h,
                                           DWORD *last_err) {
  HDEVINFO hdev = SetupDiGetClassDevsW(NULL, L"USB", NULL,
                                       DIGCF_ALLCLASSES | DIGCF_PRESENT);
  DWORD idx = 0;
  SP_DEVINFO_DATA dev_info;

  if (hdev == INVALID_HANDLE_VALUE) {
    return 0;
  }
  memset(&dev_info, 0, sizeof(dev_info));
  dev_info.cbSize = (DWORD)sizeof(dev_info);
  while (SetupDiEnumDeviceInfo(hdev, idx++, &dev_info)) {
    WCHAR id_buf[512];
    DWORD id_len = 0;
    HKEY key;
    const WCHAR *value_names[2] = {L"DeviceInterfaceGUIDs",
                                   L"DeviceInterfaceGUID"};
    size_t vi;

    memset(id_buf, 0, sizeof(id_buf));
    if (!SetupDiGetDeviceInstanceIdW(hdev, &dev_info, id_buf, 511, &id_len) ||
        !gu_wide_eq_ci(id_buf, target_instance_w)) {
      continue;
    }
    key = SetupDiOpenDevRegKey(hdev, &dev_info, DICS_FLAG_GLOBAL, 0, DIREG_DEV,
                               KEY_READ);
    if (key == INVALID_HANDLE_VALUE) {
      break;
    }
    for (vi = 0; vi < 2; vi++) {
      DWORD reg_type = 0;
      DWORD size = 0;
      BYTE *raw;
      const WCHAR *cur;
      if (RegQueryValueExW(key, value_names[vi], NULL, &reg_type, NULL,
                           &size) != ERROR_SUCCESS ||
          size < sizeof(WCHAR) || size > 16384U) {
        continue;
      }
      raw = (BYTE *)calloc(1, size + sizeof(WCHAR) * 2);
      if (!raw) {
        continue;
      }
      if (RegQueryValueExW(key, value_names[vi], NULL, &reg_type, raw, &size) ==
          ERROR_SUCCESS) {
        if (reg_type == REG_MULTI_SZ) {
          for (cur = (const WCHAR *)raw; *cur != L'\0';
               cur += wcslen(cur) + 1) {
            GUID guid;
            if (gu_parse_guid_w(cur, &guid) &&
                gu_try_open_winusb_for_guid(&guid, target_instance_w, h,
                                            last_err)) {
              free(raw);
              RegCloseKey(key);
              SetupDiDestroyDeviceInfoList(hdev);
              return 1;
            }
          }
        } else if (reg_type == REG_SZ) {
          GUID guid;
          if (gu_parse_guid_w((const WCHAR *)raw, &guid) &&
              gu_try_open_winusb_for_guid(&guid, target_instance_w, h,
                                          last_err)) {
            free(raw);
            RegCloseKey(key);
            SetupDiDestroyDeviceInfoList(hdev);
            return 1;
          }
        }
      }
      free(raw);
    }
    RegCloseKey(key);
    break;
  }
  SetupDiDestroyDeviceInfoList(hdev);
  return 0;
}

void *gu_win_ns35_open(const char *instance_id_utf8, char *error_buf,
                       size_t error_cap, uint32_t *win32_error) {
  WCHAR *target_w = NULL;
  GuWinNs35Handle *h = NULL;
  FARPROC proc;
  DWORD last_err = 0;

  if (win32_error) {
    *win32_error = 0;
  }
  if (!instance_id_utf8 || instance_id_utf8[0] == '\0') {
    gu_set_error(error_buf, error_cap, "Missing NS35 USB instance ID");
    return NULL;
  }
  target_w = gu_utf8_to_wide(instance_id_utf8);
  if (!target_w) {
    gu_set_error(error_buf, error_cap, "Invalid UTF-8 NS35 USB instance ID");
    return NULL;
  }

  h = (GuWinNs35Handle *)calloc(1, sizeof(*h));
  if (!h) {
    free(target_w);
    gu_set_error(error_buf, error_cap, "Out of memory allocating NS35 handle");
    return NULL;
  }
  h->dev = INVALID_HANDLE_VALUE;

  h->winusb_dll = LoadLibraryW(L"winusb.dll");
  if (!h->winusb_dll) {
    last_err = GetLastError();
    if (win32_error) {
      *win32_error = (uint32_t)last_err;
    }
    gu_set_error(error_buf, error_cap,
                 "Failed to load winusb.dll. Bind WinUSB to the NS35 device "
                 "(343C:0000 / 1F29:0000) via Zadig on Windows.");
    free(h);
    free(target_w);
    return NULL;
  }

  proc = GetProcAddress(h->winusb_dll, "WinUsb_Initialize");
  if (proc) {
    memcpy(&h->fn_init, &proc, sizeof(h->fn_init));
  }
  proc = GetProcAddress(h->winusb_dll, "WinUsb_ControlTransfer");
  if (proc) {
    memcpy(&h->fn_control, &proc, sizeof(h->fn_control));
  }
  proc = GetProcAddress(h->winusb_dll, "WinUsb_Free");
  if (proc) {
    memcpy(&h->fn_free, &proc, sizeof(h->fn_free));
  }
  proc = GetProcAddress(h->winusb_dll, "WinUsb_GetOverlappedResult");
  if (proc) {
    memcpy(&h->fn_get_overlapped, &proc, sizeof(h->fn_get_overlapped));
  }

  if (!h->fn_init || !h->fn_control || !h->fn_free) {
    gu_set_error(error_buf, error_cap,
                 "winusb.dll is missing required WinUsb_* exports");
    FreeLibrary(h->winusb_dll);
    free(h);
    free(target_w);
    return NULL;
  }

  if (!gu_try_open_winusb_for_guid(&GU_GUID_DEVINTERFACE_USB_DEVICE, target_w,
                                   h, &last_err) &&
      !gu_try_open_custom_winusb_guids(target_w, h, &last_err)) {
    char msg[448];
    if (win32_error) {
      *win32_error = (uint32_t)last_err;
    }
    snprintf(msg, sizeof(msg),
             "No WinUSB interface could be opened for NS35 device %s "
             "(win32=%lu). The Switch 2 Dock lacks a Microsoft OS descriptor, "
             "so Windows requires binding the WinUSB driver to 343C:0000 / "
             "1F29:0000 (for example via Zadig) before updating.",
             instance_id_utf8, (unsigned long)last_err);
    gu_set_error(error_buf, error_cap, msg);
    FreeLibrary(h->winusb_dll);
    free(h);
    free(target_w);
    return NULL;
  }

  free(target_w);
  return h;
}

static BOOL gu_ns35_overlapped_result(GuWinNs35Handle *h, LPOVERLAPPED ov,
                                      LPDWORD transferred, BOOL wait) {
  if (h->fn_get_overlapped) {
    return h->fn_get_overlapped(h->winusb, ov, transferred, wait);
  }
  return GetOverlappedResult(h->dev, ov, transferred, wait);
}

int gu_win_ns35_control_transfer(void *context, uint8_t request_type,
                                 uint8_t request, uint16_t value,
                                 uint16_t index, uint8_t *bytes,
                                 uint16_t length, uint32_t timeout_ms,
                                 size_t *actual, char *error_buf,
                                 size_t error_cap, uint32_t *win32_error) {
  GuWinNs35Handle *h = (GuWinNs35Handle *)context;
  GU_WINUSB_SETUP_PACKET pkt;
  OVERLAPPED ov;
  HANDLE ev = NULL;
  DWORD transferred = 0;
  DWORD err = ERROR_SUCCESS;
  BOOL ok;

  if (actual) {
    *actual = 0;
  }
  if (win32_error) {
    *win32_error = 0;
  }
  if (!h || h->dev == INVALID_HANDLE_VALUE || !h->winusb) {
    gu_set_error(error_buf, error_cap, "NS35 WinUSB handle is closed");
    return 2;
  }

  ev = CreateEventW(NULL, TRUE, FALSE, NULL);
  if (!ev) {
    err = GetLastError();
    if (win32_error) {
      *win32_error = (uint32_t)err;
    }
    gu_set_error(error_buf, error_cap,
                 "Failed to create overlapped event for NS35 control transfer");
    return 4;
  }

  memset(&ov, 0, sizeof(ov));
  ov.hEvent = ev;
  memset(&pkt, 0, sizeof(pkt));
  pkt.RequestType = request_type;
  pkt.Request = request;
  pkt.Value = value;
  pkt.Index = index;
  pkt.Length = length;

  ok = h->fn_control(h->winusb, pkt, bytes, (ULONG)length, &transferred, &ov);
  if (!ok) {
    err = GetLastError();
    if (err == ERROR_IO_PENDING) {
      DWORD wait_ms = timeout_ms > 0 ? timeout_ms : 1U;
      DWORD wait_res = WaitForSingleObject(ev, wait_ms);
      if (wait_res == WAIT_OBJECT_0) {
        if (gu_ns35_overlapped_result(h, &ov, &transferred, FALSE)) {
          err = ERROR_SUCCESS;
        } else {
          err = GetLastError();
        }
      } else if (wait_res == WAIT_TIMEOUT) {
        CancelIoEx(h->dev, &ov);
        (void)gu_ns35_overlapped_result(h, &ov, &transferred, TRUE);
        err = ERROR_SEM_TIMEOUT;
      } else {
        err = GetLastError();
        CancelIoEx(h->dev, &ov);
        (void)gu_ns35_overlapped_result(h, &ov, &transferred, TRUE);
      }
    }
  }

  CloseHandle(ev);

  if (actual) {
    *actual = (size_t)transferred;
  }
  if (win32_error) {
    *win32_error = (uint32_t)err;
  }
  if (err != ERROR_SUCCESS) {
    char msg[256];
    snprintf(msg, sizeof(msg),
             "NS35 WinUSB EP0 control transfer failed "
             "(bmRequestType=0x%02x bRequest=0x%02x wValue=0x%04x "
             "wIndex=0x%04x len=%u): win32=%lu",
             (unsigned int)request_type, (unsigned int)request,
             (unsigned int)value, (unsigned int)index, (unsigned int)length,
             (unsigned long)err);
    gu_set_error(error_buf, error_cap, msg);
    return gu_classify_win32_ns35_error(err);
  }
  return 0;
}

void gu_win_ns35_close(void *context) {
  GuWinNs35Handle *h = (GuWinNs35Handle *)context;
  if (!h) {
    return;
  }
  if (h->winusb && h->fn_free) {
    h->fn_free(h->winusb);
    h->winusb = NULL;
  }
  if (h->dev != INVALID_HANDLE_VALUE) {
    CloseHandle(h->dev);
    h->dev = INVALID_HANDLE_VALUE;
  }
  if (h->winusb_dll) {
    FreeLibrary(h->winusb_dll);
    h->winusb_dll = NULL;
  }
  free(h);
}
