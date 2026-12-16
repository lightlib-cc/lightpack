/*
 * version.c: the ABI tag, lpk_abi_MAJOR_MINOR, that every object compiled
 * with lightpack's headers refers to: see <lightpack/version.h>.
 *
 * It is an absolute symbol, with no storage, so linking it costs a program
 * nothing. A program refers to it from each of its objects that includes a
 * header of lightpack's, so the linker takes this object from
 * liblightpack.a whatever else the program uses, and nothing more with it:
 * it is in an object of its own, which calls nothing.
 */

#include <lightpack/version.h>

__asm__(".globl " lpk_version_text(LPK_ABI_TAG) "\n\t"
        ".set " lpk_version_text(LPK_ABI_TAG) ", 0");
