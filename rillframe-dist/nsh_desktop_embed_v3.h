/* Additive NSH desktop embedding ABI v3. V1/V2 queries and layouts unchanged.
 * Every v3 view has owner-controlled main-window close (effective
 * closeOnPress=false before app load/show, regardless of subsequent JS props).
 * Native close press, app close & Quit latch a direct owner control request.
 * Caller retires its workers/device lease, finishes/revokes any D3D binding,
 * then explicitly closes. Forced external HWND destruction/OS termination
 * is not prevented; follow the existing CLOSED retirement contract.
 */
#ifndef NSH_DESKTOP_EMBED_V3_H
#define NSH_DESKTOP_EMBED_V3_H
#include "nsh_desktop_embed_v2.h"
#ifdef __cplusplus
extern "C" {
#endif
enum {
  NSH_EMBED_V3_HIDDEN = 0, NSH_EMBED_V3_VISIBLE = 1,
  NSH_EMBED_V3_HIDDEN_EVALUATION = 2,
  NSH_EMBED_V3_NATIVE_CLOSE = 1, NSH_EMBED_V3_APP_CLOSE = 2
};
typedef struct nsh_desktop_embed_v3 {
  uint32_t version;
  uint32_t size;
  /* Same options JSON as v2. Mode 2 is an explicit hidden-only local
   * evaluation opt-in; use only trusted synthetic bundles/data. Modes 0/1
   * never expose pixel readback. Caller owns and pumps the UI thread. */
  int32_t (*create)(nsh_embed_bytes_v1 bundle, nsh_embed_bytes_v1 data_dir,
                   nsh_embed_bytes_v1 allowed, uint32_t mode,
                   nsh_embed_bytes_v1 options, uint64_t *view);
  int32_t (*poll)(uint64_t view, uint8_t *buf, uint32_t cap, uint32_t *needed);
  int32_t (*reply)(uint64_t view, uint64_t id, uint32_t ok, nsh_embed_bytes_v1 data);
  int32_t (*event)(uint64_t view, nsh_embed_bytes_v1 name, nsh_embed_bytes_v1 data);
  int32_t (*close)(uint64_t view);
  /* One coalesced first pending close reason outside the 64-command queue.
   * NO_MESSAGE means none, with reason=0. Native host v1 wait-only duplicate
   * for a v3 view remains signaled while either queue or close slot is ready,
   * and when closed. Poll both; taking close is NOT permission to destroy HWND.
   * No JS listener, callback, process-wide quit or arbitrary HWND discovery. */
  int32_t (*take_close_request)(uint64_t view, uint32_t *reason);
  /* Mode 2 only, exact live view still hidden (not a screen/window capture).
   * Synchronous offscreen draw on owner thread; no message pumping/queued
   * callbacks. At scale 1, premultiplied BGRA, stride=width*4, <=4096 each
   * dimension and <=16 MiB total. Buffer too small => NEED_BUFFER with required
   * dimensions/size, no drawing. All output pointers distinct, caller-owned,
   * aligned scalar storage and non-overlapping byte buffer. Invalid/closed/
   * rendering failure provides no pixels; never read another view or foreground.
   * Explicit trusted synthetic evaluation only; no user data or production capture. */
  int32_t (*snapshot_hidden_bgra)(uint64_t view, uint8_t *buf, uint32_t cap,
                                  uint32_t *needed, uint32_t *width,
                                  uint32_t *height, uint32_t *stride);
} nsh_desktop_embed_v3;
/* Static table valid while mapped; NULL unless requested == 3. */
const nsh_desktop_embed_v3 *nsh_desktop_embed_query_v3(uint32_t requested);
#ifdef __cplusplus
}
#endif
#endif
