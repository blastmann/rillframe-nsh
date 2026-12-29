/* NSH desktop embedding ABI v1. This header is a candidate until published.
 * A view is a one-shot instance. Functions run on its creator's UI thread.
 * All byte buffers are UTF-8, caller-owned, non-overlapping, and used only
 * during a call. No callbacks or engine-owned allocations cross the ABI.
 * Caller verifies the local bundle and its sibling assets before create.
 */
#ifndef NSH_DESKTOP_EMBED_V1_H
#define NSH_DESKTOP_EMBED_V1_H
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
enum {
  NSH_EMBED_OK = 0, NSH_EMBED_INVALID = 1, NSH_EMBED_BUNDLE_REJECTED = 2,
  NSH_EMBED_INTERNAL = 3, NSH_EMBED_NO_MESSAGE = 4, NSH_EMBED_NEED_BUFFER = 5,
  NSH_EMBED_CLOSED = 6
};
typedef struct nsh_embed_bytes_v1 {
  const uint8_t *ptr;
  uint32_t len;
} nsh_embed_bytes_v1;
typedef struct nsh_desktop_embed_v1 {
  uint32_t version;
  uint32_t size;
  /* Allowed commands: JSON array of up to 128 unique nonempty names.
   * Caller pumps platform messages. visible=0 for hidden smoke; 1 normal.
   * On rare partial-create failure, nonzero *view is a retired handle to close.
   */
  int32_t (*create)(nsh_embed_bytes_v1 bundle, nsh_embed_bytes_v1 data_dir,
                   nsh_embed_bytes_v1 allowed, uint32_t visible, uint64_t *view);
  /* Returns a JSON object {id,name,data,post}. needed never includes a NUL.
   * If too small, the request is not consumed. Posts carry id=0. Call IDs are unique in this module.
   */
  int32_t (*poll)(uint64_t view, uint8_t *buf, uint32_t cap, uint32_t *needed);
  /* ok is 0 (JSON string error) or 1 (arbitrary JSON value). */
  int32_t (*reply)(uint64_t view, uint64_t id, uint32_t ok, nsh_embed_bytes_v1 data);
  int32_t (*event)(uint64_t view, nsh_embed_bytes_v1 name, nsh_embed_bytes_v1 data);
  /* Closes the view and rejects queued/pending calls before success. */
  int32_t (*close)(uint64_t view);
} nsh_desktop_embed_v1;
/* Static table valid while module remains mapped; NULL on unsupported major. */
const nsh_desktop_embed_v1 *nsh_desktop_embed_query_v1(uint32_t requested);
#ifdef __cplusplus
}
#endif
#endif
