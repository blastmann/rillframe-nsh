/* Compile-only C ABI regression for both released v1 and candidate v2. */
#include <stddef.h>
#include "nsh_desktop_embed_v2.h"
#if defined(__cplusplus)
#define ASSERT static_assert
#else
#define ASSERT _Static_assert
#endif
#if UINTPTR_MAX == UINT64_MAX
ASSERT(sizeof(nsh_embed_bytes_v1) == 16, "x64 byte buffer shape");
ASSERT(sizeof(nsh_desktop_embed_v1) == 48, "x64 v1 table shape");
ASSERT(sizeof(nsh_desktop_embed_v2) == 48, "x64 v2 table shape");
#endif
#define SAME_OFFSET(member) ASSERT(offsetof(nsh_desktop_embed_v1, member) == offsetof(nsh_desktop_embed_v2, member), "table field offset changed")
SAME_OFFSET(version);
SAME_OFFSET(size);
SAME_OFFSET(create);
SAME_OFFSET(poll);
SAME_OFFSET(reply);
SAME_OFFSET(event);
SAME_OFFSET(close);
void check_query_types(void) {
    const nsh_desktop_embed_v1 *(*query_v1)(uint32_t) = nsh_desktop_embed_query_v1;
    const nsh_desktop_embed_v2 *(*query_v2)(uint32_t) = nsh_desktop_embed_query_v2;
    const nsh_desktop_embed_v2 *v2 = query_v2(2);
    int32_t (*create_v2)(nsh_embed_bytes_v1,nsh_embed_bytes_v1,nsh_embed_bytes_v1,uint32_t,nsh_embed_bytes_v1,uint64_t *) = v2->create;
    (void)query_v1;
    (void)create_v2;
}
