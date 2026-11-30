# One image, several containers: main.py starts each pipeline stage in its own
# container from this image, with only the permissions that stage needs
# (static analysis: network to clone the target; LLM triage: network for the API;
# harness builds, fuzzing and crash replay: no network, non-root, all capabilities dropped;
# fuzzing also gets a read-only root, CPU/memory/process caps and one writable directory).
FROM ubuntu:24.04

ARG DEBIAN_FRONTEND=noninteractive
# AFL++ 4.09c from Ubuntu noble is built against LLVM 17. It needs the LLVM 17
# sanitizer runtimes (libclang-rt-17-dev) and lld-17 to link -fsanitize=address
# binaries; without them ASan builds fail to link.
RUN apt-get update && apt-get install -y --no-install-recommends \
        python3 python3-pip git curl unzip ca-certificates file xxd \
        clang-17 llvm-17 lld-17 libclang-rt-17-dev \
        afl++ \
        gcc g++ make cmake autoconf automake libtool pkg-config \
    && rm -rf /var/lib/apt/lists/* \
    && ln -sf /usr/bin/clang-17 /usr/local/bin/clang \
    && ln -sf /usr/bin/clang++-17 /usr/local/bin/clang++ \
    && ln -sf /usr/bin/llvm-symbolizer-17 /usr/local/bin/llvm-symbolizer

RUN pip3 install --no-cache-dir --break-system-packages semgrep==1.185.0 anthropic==2.14.0 qrcode==8.2

ARG TARGETARCH
RUN if [ "$TARGETARCH" = arm64 ]; then p=linux-arm64; else p=linux64; fi \
    && curl -fsSL -o /tmp/codeql.zip https://github.com/github/codeql-cli-binaries/releases/download/v2.27.4/codeql-$p.zip \
    && unzip -q /tmp/codeql.zip -d /opt && rm /tmp/codeql.zip

# shared home so packs are found no matter which uid runs the container
# codeql db goes in a docker volume at /codeql, it hangs on a mounted host folder
ENV PATH=/opt/codeql:$PATH HOME=/home/llmfuzz LLMFUZZ_CONTAINER=1 \
    ASAN_SYMBOLIZER_PATH=/usr/bin/llvm-symbolizer-17 \
    AFL_SKIP_CPUFREQ=1 AFL_NO_AFFINITY=1 AFL_TRY_AFFINITY=0
COPY static_analysis/codeql/qlpack.yml static_analysis/codeql/codeql-pack.lock.yml /tmp/qlpack/
RUN mkdir -p $HOME \
    && codeql pack download codeql/cpp-queries codeql/cpp-all \
    && cd /tmp/qlpack && codeql pack install \
    && chmod -R a+rwX $HOME \
    && mkdir -m 777 /codeql \
    && git config --system safe.directory '*'

# Fail the build early if the fuzzing toolchain can't produce an ASan binary.
RUN echo 'int main(int c,char**v){char b[4];return b[c];}' > /tmp/t.c \
    && AFL_QUIET=1 AFL_USE_ASAN=1 afl-clang-fast -g /tmp/t.c -o /tmp/t \
    && rm -f /tmp/t /tmp/t.c && afl-fuzz -h 2>&1 | head -1

WORKDIR /llmfuzz
