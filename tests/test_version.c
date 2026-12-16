/*
 * test_version.c: <lightpack/version.h>, the version and the ABI tag, as
 * the compiler sees them.
 *
 * The macros must agree with each other: LPK_VERSION_STRING is the three
 * numbers, in decimal, with dots between them; lpk_version() is the three
 * as one number, with the minor and the patch under 100 so that no two
 * versions share it; and the ABI tag is lpk_abi_MAJOR_MINOR of the same
 * numbers. #if takes the numbers, as a program may test them.
 *
 * That the tag keeps a program built with one minor version's headers
 * from linking with another's library is not checked here, where both are
 * this tree's: it is seen by building them of two versions.
 */

#include "test.h"
#include <lightpack/version.h>
#include <lightc/string.h>

static_assert(LPK_VERSION_MAJOR >= 0 && LPK_VERSION_MINOR >= 0 && LPK_VERSION_PATCH >= 0,
              "the version's numbers are not negative");
static_assert(LPK_VERSION_MINOR < 100 && LPK_VERSION_PATCH < 100,
              "the minor and the patch are under 100, so that lpk_version() is one version's alone");

/* Write value in decimal at out, and return the end of what it wrote. */
static char *put_decimal(char *out, int64_t value) {
    char digits[24];
    size_t count = 0;
    do {
        digits[count++] = (char)('0' + value % 10);
        value /= 10;
    } while (value > 0);
    while (count > 0) *out++ = digits[--count];
    return out;
}

static void test_the_version_string_is_the_three_numbers(void) {
    char expected[80];
    char *end = expected;
    end = put_decimal(end, LPK_VERSION_MAJOR);
    *end++ = '.';
    end = put_decimal(end, LPK_VERSION_MINOR);
    *end++ = '.';
    end = put_decimal(end, LPK_VERSION_PATCH);
    const char *string = LPK_VERSION_STRING;
    TEST_ASSERT_STR_EQ(string, lc_string_length(string), expected, (size_t)(end - expected));
    /* A string literal, whose size is its length and its NUL. */
    TEST_ASSERT_EQ(sizeof(LPK_VERSION_STRING), (size_t)(end - expected) + 1);
}

static void test_lpk_version_is_the_three_numbers_as_one(void) {
    TEST_ASSERT_EQ(lpk_version(), LPK_VERSION_MAJOR * 10000 + LPK_VERSION_MINOR * 100 + LPK_VERSION_PATCH);
    TEST_ASSERT_EQ(lpk_version() / 10000, LPK_VERSION_MAJOR);
    TEST_ASSERT_EQ(lpk_version() / 100 % 100, LPK_VERSION_MINOR);
    TEST_ASSERT_EQ(lpk_version() % 100, LPK_VERSION_PATCH);
}

static void test_the_abi_tag_is_of_the_major_and_the_minor(void) {
    char expected[80] = "lpk_abi_";
    char *end = expected + lc_string_length(expected);
    end = put_decimal(end, LPK_VERSION_MAJOR);
    *end++ = '_';
    end = put_decimal(end, LPK_VERSION_MINOR);
    const char *tag = lpk_version_text(LPK_ABI_TAG);
    TEST_ASSERT_STR_EQ(tag, lc_string_length(tag), expected, (size_t)(end - expected));
    /* lpk_abi_name makes the tag of any two numbers. */
    const char *other = lpk_version_text(lpk_abi_name(12, 345));
    TEST_ASSERT_STR_EQ(other, lc_string_length(other), "lpk_abi_12_345", (size_t)14);
}

/* #if takes the numbers, as a program may test them. */
static void test_if_takes_the_version(void) {
    int found = 0;
#if LPK_VERSION_MAJOR * 10000 + LPK_VERSION_MINOR * 100 + LPK_VERSION_PATCH >= 1
    found++;
#endif
#if defined(LPK_VERSION_MAJOR) && defined(LPK_VERSION_MINOR) && defined(LPK_VERSION_PATCH)
    found++;
#endif
    TEST_ASSERT_EQ(found, 2);
}

int main(int argc, char **argv, char **envp) {
    (void)envp;
    test_init(argc, argv);
    TEST_RUN(test_the_version_string_is_the_three_numbers);
    TEST_RUN(test_lpk_version_is_the_three_numbers_as_one);
    TEST_RUN(test_the_abi_tag_is_of_the_major_and_the_minor);
    TEST_RUN(test_if_takes_the_version);
    return test_main();
}
