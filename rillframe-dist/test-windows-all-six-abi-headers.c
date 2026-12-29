/* Compile-only compatibility observation: the six unchanged public headers. */
#include <stddef.h>
#include "nsh_desktop_embed_v1.h"
#include "nsh_desktop_embed_v2.h"
#include "nsh_desktop_embed_v3.h"
#include "nsh_windows_d3d11_target_v1.h"
#include "nsh_windows_d3d11_target_v2.h"
#include "nsh_windows_desktop_host_v1.h"
_Static_assert(UINTPTR_MAX == UINT64_MAX, "expected x64 ABI");
_Static_assert(sizeof(nsh_embed_bytes_v1) == 16, "byte buffer");
_Static_assert(sizeof(nsh_desktop_embed_v1) == 48, "v1 embed");
_Static_assert(sizeof(nsh_desktop_embed_v2) == 48, "v2 embed");
_Static_assert(sizeof(nsh_desktop_embed_v3) == 64, "v3 embed");
_Static_assert(sizeof(nsh_windows_d3d11_target_v1) == 40, "v1 target");
_Static_assert(sizeof(nsh_windows_d3d11_target_v2) == 64, "v2 target");
_Static_assert(sizeof(nsh_windows_desktop_host_v1) == 24, "v1 host");
_Static_assert(offsetof(nsh_windows_d3d11_target_v2, common) == 0, "counted prefix");
_Static_assert(offsetof(nsh_desktop_embed_v3, take_close_request) == 48, "v3 close slot");
_Static_assert(offsetof(nsh_desktop_embed_v3, snapshot_hidden_bgra) == 56, "v3 snapshot slot");
