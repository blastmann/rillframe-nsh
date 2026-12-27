/* NSH Windows desktop embedding ABI v2, additive to the released v1.
 * This candidate changes only create: all other v1 behavior, ownership and
 * bounded queued JSON semantics remain identical. Query v1 for old hosts.
 * V2 options are caller-owned UTF-8 JSON, 16 KiB maximum. Required fields:
 * appId (nonempty ASCII letters/digits/dot/dash/underscore, <=128 bytes),
 * title (nonblank UTF-8, <=1024 bytes, no NUL), width and height (integer
 * initial window points, each 1..16384), appearance (system/light/dark).
 * Optional iconPath is a caller-verified local absolute existing .ico path
 * (<=4096 bytes) or null. Unknown/duplicate fields and invalid values are
 * rejected before creating a view. The caller still verifies its bundle,
 * resources, data directory, and icon before calling. Initialization does
 * not grant notification, login item or process-wide AppUserModelID changes.
 * Host-specific HWND access, wake and native component APIs are not added.
 */
#ifndef NSH_DESKTOP_EMBED_V2_H
#define NSH_DESKTOP_EMBED_V2_H
#include "nsh_desktop_embed_v1.h"
#ifdef __cplusplus
extern "C" {
#endif
typedef struct nsh_desktop_embed_v2 {
  uint32_t version;
  uint32_t size;
  int32_t (*create)(nsh_embed_bytes_v1 bundle, nsh_embed_bytes_v1 data_dir,
                   nsh_embed_bytes_v1 allowed, uint32_t visible,
                   nsh_embed_bytes_v1 options, uint64_t *view);
  int32_t (*poll)(uint64_t view, uint8_t *buf, uint32_t cap, uint32_t *needed);
  int32_t (*reply)(uint64_t view, uint64_t id, uint32_t ok, nsh_embed_bytes_v1 data);
  int32_t (*event)(uint64_t view, nsh_embed_bytes_v1 name, nsh_embed_bytes_v1 data);
  int32_t (*close)(uint64_t view);
} nsh_desktop_embed_v2;
/* Static table valid while mapped; NULL unless requested == 2. */
const nsh_desktop_embed_v2 *nsh_desktop_embed_query_v2(uint32_t requested);
#ifdef __cplusplus
}
#endif
#endif
