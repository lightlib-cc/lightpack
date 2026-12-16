#ifndef LIGHTPACK_VERSION_H
#define LIGHTPACK_VERSION_H

#include <stdint.h>

/*
 * The version of lightpack, and the one place it is written: configure
 * reads it from here, and the rest of this header is made from it. Every
 * other header of lightpack's includes this one, so each gives the version
 * and the ABI tag.
 *
 * As lightc's, a tree between two releases says the last one, until the
 * next one's release commit. A tree before the first release, 0.0.1, says
 * 0.0.1.
 */
#define LPK_VERSION_MAJOR 0
#define LPK_VERSION_MINOR 0
#define LPK_VERSION_PATCH 1

/* Give the text of what x expands to, as a string literal:
 * lpk_version_text(LPK_VERSION_MINOR) is "0". */
#define lpk_version_text_(x) #x
#define lpk_version_text(x)  lpk_version_text_(x)

/* The version as a string literal, "MAJOR.MINOR.PATCH", such as "0.0.1",
 * made of the three macros above. */
#define LPK_VERSION_STRING                                                     \
    lpk_version_text(LPK_VERSION_MAJOR) "." lpk_version_text(LPK_VERSION_MINOR) \
    "." lpk_version_text(LPK_VERSION_PATCH)

/* Return the version as one integer: major * 10000 + minor * 100 + patch,
 * so 1 for 0.0.1. It allocates nothing and makes no system call, and any
 * thread, a signal handler and the child of a raw clone may call it. */
[[gnu::const]]
static inline int32_t lpk_version(void) {
    return LPK_VERSION_MAJOR * 10000 + LPK_VERSION_MINOR * 100 + LPK_VERSION_PATCH;
}

/*
 * The ABI tag, lpk_abi_MAJOR_MINOR, such as lpk_abi_0_0: liblightpack.a
 * defines it, in src/version.c, and each object compiled with these
 * headers refers to it. A program built with the headers of one minor
 * version and linked with the library of another then fails to link, with
 * "undefined reference to `lpk_abi_...'", instead of running with structs
 * laid out two ways: the caller allocates each codec's state, and a minor
 * version may change its size and layout, so a step would write past a
 * state that the program made too small. Patch versions share a tag: they
 * keep the ABI, so a release that changes a layout is a minor one.
 *
 * The tag tells two minor versions apart, and nothing finer: two trees of
 * one minor version have one tag, whatever changed between them, so a
 * program and the library it links are built from one tree.
 *
 * The reference is a word in .lightc_abi, the section of lightc's own tag,
 * so that lightc's linker scripts, which KEEP that section through
 * --gc-sections, keep this one too; a section of lightpack's own, which
 * nothing refers to, would be dropped, and its reference never checked.
 * The section is not loaded, so it costs the program no memory, and the
 * library defines the tag as an absolute symbol, which takes no space. A
 * shared object compiled with -fPIC has no reference, as it has none to
 * lightc's tag. A PIE program has one.
 */

/* Give the name of the ABI tag of a major and a minor version:
 * lpk_abi_name(0, 0) is lpk_abi_0_0. */
#define lpk_abi_name_(major, minor) lpk_abi_##major##_##minor
#define lpk_abi_name(major, minor)  lpk_abi_name_(major, minor)

/* The tag of these headers, lpk_abi_0_0 for 0.0.1. */
#define LPK_ABI_TAG lpk_abi_name(LPK_VERSION_MAJOR, LPK_VERSION_MINOR)

/* The reference, in each object but one compiled with -fPIC and no
 * -fPIE. */
#if !defined(__PIC__) || defined(__PIE__)
__asm__(".pushsection .lightc_abi,\"\",%progbits\n\t"
        ".quad " lpk_version_text(LPK_ABI_TAG) "\n\t"
        ".popsection");
#endif

#endif /* LIGHTPACK_VERSION_H */
