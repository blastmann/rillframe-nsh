/* Compile-only x64 layout and calling contract. */
#include <stddef.h>
#include "nsh_windows_desktop_host_v1.h"
#include "nsh_desktop_embed_v2.h"
#if defined(__cplusplus)
#define ASSERT static_assert
#else
#define ASSERT _Static_assert
#endif
#if UINTPTR_MAX == UINT64_MAX
ASSERT(sizeof(nsh_desktop_embed_v1) == 48, "v1 must remain unchanged");
ASSERT(sizeof(nsh_desktop_embed_v2) == 48, "v2 must remain unchanged");
ASSERT(sizeof(nsh_windows_desktop_host_v1) == 24, "x64 host table");
ASSERT(offsetof(nsh_windows_desktop_host_v1, owner_hwnd) == 8, "owner slot");
ASSERT(offsetof(nsh_windows_desktop_host_v1, duplicate_wake_event) == 16, "wake slot");
#endif
void check_host_query_type(void) {
    const nsh_windows_desktop_host_v1 *(*query)(uint32_t) = nsh_windows_desktop_host_query_v1;
    const nsh_windows_desktop_host_v1 *table = query(1);
    int32_t (*borrow)(uint64_t, uintptr_t *) = table->owner_hwnd;
    int32_t (*wake)(uint64_t, uintptr_t *) = table->duplicate_wake_event;
    (void)borrow;
    (void)wake;
}
