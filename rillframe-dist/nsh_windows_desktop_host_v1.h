/* Optional Windows host integration for a live desktop embed v1/v2 view.
 * Independent versioned table: does not modify either embed ABI or D3D ABI.
 * Both operations run on the view's creating UI thread. Outputs are aligned,
 * caller-owned uintptr_t; on error valid outputs are zero. View IDs are
 * module-local, not HWNDs. No callback or engine allocation crosses the ABI.
 */
#ifndef NSH_WINDOWS_DESKTOP_HOST_V1_H
#define NSH_WINDOWS_DESKTOP_HOST_V1_H
#include "nsh_desktop_embed_v1.h"
#ifdef __cplusplus
extern "C" {
#endif
typedef struct nsh_windows_desktop_host_v1 {
  uint32_t version;
  uint32_t size;
  /* Borrow the current view's exact live top-level AppView host HWND, never
   * a D3D child, foreground window or another view. Borrow is for immediate
   * owner-thread use, not a lease across message dispatch, close or plugin
   * unload. Do not destroy or transfer ownership of this HWND. A later call
   * returns CLOSED after native destruction, retirement or wrong-thread use.
   */
  int32_t (*owner_hwnd)(uint64_t view, uintptr_t *hwnd);
  /* Duplicate an unnamed per-view manual-reset Win32 Event, SYNCHRONIZE only.
   * Caller owns this duplicate and must CloseHandle it, only after its
   * waits finish. Never reset/signal it; engine keeps the original.
   * Event is set when queued messages are available, including repeated
   * NEED_BUFFER results, and stays set through retirement/native close.
   * Only consumption of the last queued message resets an open view's event,
   * serialized with enqueue under the queue lock. Poll CLOSED is terminal;
   * stop waiting on this duplicate and retire/close the view using its ABI.
   * The event is not an app worker, render, or generic Windows-message wake.
   * The host should also pump Win32 messages and its separately owned worker
   * notification. It must never call desktop engine functions on a worker.
   */
  int32_t (*duplicate_wake_event)(uint64_t view, uintptr_t *event_handle);
} nsh_windows_desktop_host_v1;
/* Static table valid while mapped; NULL unless requested == 1. */
const nsh_windows_desktop_host_v1 *nsh_windows_desktop_host_query_v1(uint32_t requested);
#ifdef __cplusplus
}
#endif
#endif
