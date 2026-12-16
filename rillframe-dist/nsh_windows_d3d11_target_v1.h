/* Optional Win32 extension to nsh_desktop_embed_v1. ABI candidate.
 * All mutating operations are on the view creator's UI thread. Quiesce and
 * revoke the lease before close. No window handle, COM ownership or allocation
 * crosses this API. A returned status uses the common ABI status enum.
 */
#ifndef NSH_WINDOWS_D3D11_TARGET_V1_H
#define NSH_WINDOWS_D3D11_TARGET_V1_H
#include "nsh_desktop_embed_v1.h"
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
/* Called synchronously during paint, never recursively. device and target are
 * borrowed ID3D11Device / ID3D11Texture2D of the same device, valid only until
 * return. Never AddRef, Release, retain, share, or queue CPU work using them.
 * Use only the supplied target synchronously on the owner's immediate context;
 * leave no referenced bindings or async use. No message pumping, exceptions or
 * unwinding across this call. Return 0 only if the target is initialized.
 * The lease arguments identify this callback, never re-authorize later use.
 */
typedef int32_t (*nsh_windows_d3d11_draw_v1)(
    uintptr_t context, uint64_t view, uint64_t binding, uint64_t device_generation,
    uint64_t source_generation, uint64_t draw_sequence, uint32_t width,
    uint32_t height, void *device, void *target);
typedef struct nsh_windows_d3d11_target_v1 {
    uint32_t version;
    uint32_t size;
    /* One active binding per view. JS must explicitly mount the NSH-owned
     * nsh.desktop.d3d11-target native element. Keep callback/context valid
     * until revoke succeeds; even user-initiated window destruction is not
     * implicit permission to unload the module or free context.
     */
    int32_t (*attach)(uint64_t view, uint64_t source_generation, uintptr_t context,
                      nsh_windows_d3d11_draw_v1 draw, uint64_t *binding);
    int32_t (*advance_source)(uint64_t view, uint64_t binding, uint64_t expected,
                              uint64_t next);
    /* Schedules paint only; does not promise a frame or a callback. */
    int32_t (*request_frame)(uint64_t view, uint64_t binding, uint64_t source_generation);
    /* Success means no callback remains on stack and none will start on this
     * binding. Foreign render-worker retirement stays the caller's duty.
     */
    int32_t (*revoke)(uint64_t view, uint64_t binding);
} nsh_windows_d3d11_target_v1;
const nsh_windows_d3d11_target_v1 *nsh_windows_d3d11_target_query_v1(uint32_t requested);
#ifdef __cplusplus
}
#endif
#endif
