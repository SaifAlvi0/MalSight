/* MalSight static test corpus - obfuscated strings.
 *
 * INERT: it only builds strings in memory and prints a fixed message.
 * Expected findings: FLOSS recovers the stack-built command line and the
 * XOR-encoded strings that a plain `strings` pass cannot see; the decoded
 * URL then becomes an indicator. Hosts use the reserved .example TLD.
 */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static volatile int armed = 0;

#define K 0x5A
/* Stored encoded in the binary; each character is folded at compile time. */
static const unsigned char ENC_URL[] = {
    'h'^K,'t'^K,'t'^K,'p'^K,':'^K,'/'^K,'/'^K,'d'^K,'e'^K,'c'^K,'o'^K,'d'^K,'e'^K,'d'^K,
    '.'^K,'m'^K,'a'^K,'l'^K,'s'^K,'i'^K,'g'^K,'h'^K,'t'^K,'-'^K,'c'^K,'2'^K,'.'^K,
    'e'^K,'x'^K,'a'^K,'m'^K,'p'^K,'l'^K,'e'^K,'/'^K,'b'^K,'e'^K,'a'^K,'c'^K,'o'^K,'n'^K,
};
static const unsigned char ENC_MUTEX[] = {
    'G'^K,'l'^K,'o'^K,'b'^K,'a'^K,'l'^K,'\\'^K,'M'^K,'a'^K,'l'^K,'S'^K,'i'^K,'g'^K,'h'^K,
    't'^K,'T'^K,'e'^K,'s'^K,'t'^K,'M'^K,'u'^K,'t'^K,'e'^K,'x'^K,
};
static const unsigned char ENC_KEY[] = {
    'S'^K,'o'^K,'f'^K,'t'^K,'w'^K,'a'^K,'r'^K,'e'^K,'\\'^K,'M'^K,'a'^K,'l'^K,'S'^K,'i'^K,
    'g'^K,'h'^K,'t'^K,'T'^K,'e'^K,'s'^K,'t'^K,'\\'^K,'C'^K,'o'^K,'n'^K,'f'^K,'i'^K,'g'^K,
};

static __attribute__((noinline)) void decode(char *out, const unsigned char *in, size_t n)
{
    for (size_t i = 0; i < n; i++)
        out[i] = (char)(in[i] ^ K);
    out[n] = 0;
}

static __attribute__((noinline)) void use(const char *s)
{
    if (armed == 0x4D53)
        OutputDebugStringA(s);
}

int main(void)
{
    char url[64], mutex[64], key[64];
    /* Built one character at a time on the stack: no contiguous string in the file. */
    char command[] = { 'c','m','d','.','e','x','e',' ','/','c',' ','w','h','o','a','m','i',
                       ' ','/','a','l','l',0 };
    char pipe[] = { '\\','\\','.','\\','p','i','p','e','\\','m','s','t','e','s','t',0 };

    decode(url, ENC_URL, sizeof ENC_URL);
    decode(mutex, ENC_MUTEX, sizeof ENC_MUTEX);
    decode(key, ENC_KEY, sizeof ENC_KEY);
    use(command);
    use(pipe);
    use(url);
    use(mutex);
    use(key);
    if (armed == 0x4D53)
        CreateMutexA(NULL, FALSE, mutex);
    puts("MalSight static test file (obfuscated strings). Inert.");
    return 0;
}
