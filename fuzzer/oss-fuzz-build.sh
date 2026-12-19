#!/bin/bash -eu

# Build the library with the sanitizer and instrumentation flags supplied by
# OSS-Fuzz, then link every in-tree harness against the selected fuzzing engine.
cmake -S . -B "$WORK/build-oss-fuzz" \
  -DCMAKE_C_COMPILER="$CC" \
  -DCMAKE_C_FLAGS="$CFLAGS" \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -Dsctp_build_programs=OFF \
  -Dsctp_build_fuzzer=OFF \
  -Dsctp_debug=OFF \
  -Dsctp_invariants=ON
cmake --build "$WORK/build-oss-fuzz" --target usrsctp --parallel "$(nproc)"

library="$WORK/build-oss-fuzz/usrsctplib/libusrsctp.a"
helper_object="$WORK/programs_helper.o"
"$CC" $CFLAGS -Iusrsctplib -c programs/programs_helper.c -o "$helper_object"

build_fuzzer() {
  target="$1"
  source="$2"
  shift 2
  object="$WORK/$target.o"
  "$CC" $CFLAGS -Iusrsctplib "$@" -c "fuzzer/$source.c" -o "$object"
  "$CXX" $CXXFLAGS -o "$OUT/$target" "$object" "$helper_object" \
    $LIB_FUZZING_ENGINE "$library" -pthread
}

build_fuzzer fuzzer_connect fuzzer_connect -DFUZZING_STAGE=0
build_fuzzer fuzzer_listen fuzzer_listen
build_fuzzer fuzzer_fragment fuzzer_fragment
build_fuzzer fuzzer_socket_options fuzzer_socket_options

# Ship the same committed seed corpora and dictionaries used by local CIFuzz.
mkdir -p "$WORK/corpus-connect" "$WORK/corpus-listen" \
  "$WORK/corpus-fragment" "$WORK/corpus-socket-options"
cp -a fuzzer/CORPUS_CONNECT/. "$WORK/corpus-connect/"
cp -a tests/fuzz-corpus/fuzzer_connect/. "$WORK/corpus-connect/"
cp -a fuzzer/CORPUS_LISTEN/. "$WORK/corpus-listen/"
cp -a fuzzer/CORPUS_FRAGMENT/. "$WORK/corpus-fragment/"
cp -a fuzzer/CORPUS_SOCKET_OPTIONS/. "$WORK/corpus-socket-options/"
zip -jr "$OUT/fuzzer_connect_seed_corpus.zip" "$WORK/corpus-connect"
zip -jr "$OUT/fuzzer_listen_seed_corpus.zip" "$WORK/corpus-listen"
zip -jr "$OUT/fuzzer_fragment_seed_corpus.zip" "$WORK/corpus-fragment"
zip -jr "$OUT/fuzzer_socket_options_seed_corpus.zip" "$WORK/corpus-socket-options"
cp fuzzer/fuzzer_fragment.dict "$OUT/fuzzer_fragment.dict"
cp fuzzer/fuzzer_socket_options.dict "$OUT/fuzzer_socket_options.dict"
