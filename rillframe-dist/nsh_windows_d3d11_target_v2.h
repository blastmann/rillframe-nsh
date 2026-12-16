/* Counted device-lifetime extension; never retains the callback texture. */
#ifndef NSH_WINDOWS_D3D11_TARGET_V2_H
#define NSH_WINDOWS_D3D11_TARGET_V2_H
#include "nsh_windows_d3d11_target_v1.h"
#ifdef __cplusplus
extern "C" {
#endif
typedef struct nsh_windows_d3d11_target_v2 {
    /* Prefix uses ABI version 2, total v2 size and a device-capable attach.
     * A v1 attachment can never acquire a counted device lease. */
    nsh_windows_d3d11_target_v1 common;
    /* Only available from the current matching draw callback, once per
     * binding/device generation. The returned ID3D11Device stays referenced
     * by the engine until finish. A trusted caller may acquire additional
     * device references for its renderer, which it must release before finish.
     * The callback target, the device immediate context and any thread-affine
     * resources are NOT transferable to worker threads by this operation. */
    int32_t (*acquire_device)(uint64_t view, uint64_t binding,
                              uint64_t device_generation, uint64_t draw_sequence,
                              uint64_t *lease, void **device);
    /* Owner thread only, outside callbacks. Begin suppresses new drawing and
     * yields a one-use retirement ticket. Finish asserts that the app has
     * joined its workers and relinquished every derived device reference.
     * Engine checks the ticket/order, not foreign worker internals.
     * Both work after window destruction; revoke/close reject outstanding leases. */
    int32_t (*begin_device_retire)(uint64_t view, uint64_t binding,
                                   uint64_t lease, uint64_t *retirement_ticket);
    int32_t (*finish_device_retire)(uint64_t view, uint64_t binding,
                                    uint64_t lease, uint64_t retirement_ticket);
} nsh_windows_d3d11_target_v2;
const nsh_windows_d3d11_target_v2 *nsh_windows_d3d11_target_query_v2(uint32_t requested);
#ifdef __cplusplus
}
#endif
#endif
