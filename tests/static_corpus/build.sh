#!/bin/sh
# Build the static test corpus in a throwaway container. The executables are
# written to a Docker volume, never to the Windows host:
#
#   docker run --rm -v E:/Malsight/tests/static_corpus:/corpus:ro \
#       -v C:/Windows/System32/notepad.exe:/known/notepad.exe:ro \
#       -v malsight_corpus:/out alpine:3.20 sh /corpus/build.sh
#
# Stripped, optimised release-style builds, as real samples are. Every
# program is inert (see the header comment of each source file).
set -eu
apk add --no-cache mingw-w64-gcc upx > /dev/null

CC=x86_64-w64-mingw32-gcc
FLAGS="-O1 -s -fno-ident -Wall"
cd /corpus/src
rm -f /out/*.exe

$CC $FLAGS -o /out/t_keylog.exe   t_keylog.c   -luser32
$CC $FLAGS -o /out/t_inject.exe   t_inject.c
$CC $FLAGS -o /out/t_persist.exe  t_persist.c  -ladvapi32
$CC $FLAGS -o /out/t_ransom.exe   t_ransom.c   -ladvapi32
$CC $FLAGS -o /out/t_net.exe      t_net.c      -lwininet -lurlmon -lws2_32
$CC $FLAGS -o /out/t_evasion.exe  t_evasion.c  -ladvapi32
$CC $FLAGS -o /out/t_strings.exe  t_strings.c
$CC $FLAGS -o /out/t_benign.exe   t_benign.c

# The downloader again, packed: a packer must be recognised and must not
# hide the sample from the verdict.
cp /out/t_net.exe /out/t_net_upx.exe
upx -q -q --best /out/t_net_upx.exe

cd /out
# A modified copy of the downloader (bytes appended): similarity search must
# tie it to the original.
cp t_net.exe t_net_variant.exe
head -c 2048 /dev/zero | tr '\0' 'V' >> t_net_variant.exe

# A known-good reference: the host's own notepad.exe, when mounted at
# /known/notepad.exe (see the command above, with
# -v C:/Windows/System32/notepad.exe:/known/notepad.exe:ro). Reputation must
# recognise it and DIE must name its Microsoft toolchain.
if [ -f /known/notepad.exe ]; then
    cp /known/notepad.exe k_notepad.exe
fi

# Robustness inputs: each must be analysed or rejected cleanly, never crash.
head -c 1024 t_net.exe > r_truncated.exe                       # cut off mid-header
cp t_net.exe r_badsections.exe                                  # section table overwritten
head -c 160 /dev/zero | tr '\0' '\377' | dd of=r_badsections.exe bs=1 seek=392 conv=notrunc 2>/dev/null
printf 'This is a plain text file with an .exe name.\r\n' > r_text.exe
: > r_empty.exe
{ printf 'MZ'; head -c 4094 /dev/zero | tr '\0' 'A'; } > r_mz_junk.exe

ls -l *.exe
sha256sum *.exe > SHA256SUMS
