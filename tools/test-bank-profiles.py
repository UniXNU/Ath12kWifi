#!/usr/bin/env python3
"""Exercise patched production bank release/teardown with no radio or kernel."""
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
subprocess.run([os.sys.executable, str(ROOT / 'tools/fetch-sources.py'), '--check'], check=True)
source = ROOT / 'deps/linux/drivers/net/wireless/ath/ath12k/dp.c'


def function(text, signature):
    start = text.index(signature)
    brace = text.index('{', start)
    depth = 1
    end = brace + 1
    while depth:
        depth += (text[end] == '{') - (text[end] == '}')
        end += 1
    return text[start:end]


with tempfile.TemporaryDirectory(prefix='ath12k-bank-profiles-') as directory:
    work = Path(directory)
    (work / 'dp.c').write_bytes(source.read_bytes())
    subprocess.run(['patch', '--batch', '--forward', '--fuzz=0', '-p1', '-i',
                    str(ROOT / 'tools/patches/ath12k-dp-bank-profile-null.patch')], cwd=work, check=True)
    patched = (work / 'dp.c').read_text()
    release = function(patched, 'void ath12k_dp_tx_put_bank_profile(')
    teardown = function(patched, 'static void ath12k_dp_deinit_bank_profiles(')
    fixture = r'''
#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
typedef uint8_t u8;
struct bank_profile { unsigned num_users; };
struct ath12k_dp { struct bank_profile *bank_profiles; unsigned num_bank_profiles; int tx_bank_lock; };
struct ath12k_base { struct ath12k_dp dp; };
static unsigned locks, frees;
static void spin_lock_bh(int *lock) { assert(!*lock); *lock = 1; locks++; }
static void spin_unlock_bh(int *lock) { assert(*lock == 1); *lock = 0; }
static struct ath12k_dp *ath12k_ab_to_dp(struct ath12k_base *ab) { return &ab->dp; }
static void kfree(void *pointer) { assert(pointer); free(pointer); frees++; }
''' + release + '\n' + teardown + r'''
int main(void) {
    struct ath12k_base ab = {0};
    struct ath12k_dp *dp = &ab.dp;
    ath12k_dp_tx_put_bank_profile(NULL, 0);
    assert(locks == 0);
    ath12k_dp_tx_put_bank_profile(dp, 0);
    ath12k_dp_tx_put_bank_profile(dp, UINT8_MAX);
    assert(!dp->tx_bank_lock);
    dp->bank_profiles = calloc(3, sizeof(*dp->bank_profiles));
    assert(dp->bank_profiles);
    dp->num_bank_profiles = 3;
    dp->bank_profiles[1].num_users = 2;
    ath12k_dp_tx_put_bank_profile(dp, 1);
    assert(dp->bank_profiles[1].num_users == 1);
    ath12k_dp_tx_put_bank_profile(dp, 1);
    ath12k_dp_tx_put_bank_profile(dp, 1);
    ath12k_dp_tx_put_bank_profile(dp, 0);
    ath12k_dp_tx_put_bank_profile(dp, 3);
    ath12k_dp_tx_put_bank_profile(dp, UINT8_MAX);
    assert(dp->bank_profiles[1].num_users == 0);
    assert(dp->bank_profiles[0].num_users == 0);
    ath12k_dp_deinit_bank_profiles(&ab);
    assert(!dp->bank_profiles && !dp->num_bank_profiles && !dp->tx_bank_lock && frees == 1);
    ath12k_dp_tx_put_bank_profile(dp, 1);
    ath12k_dp_deinit_bank_profiles(&ab);
    assert(frees == 1 && !dp->tx_bank_lock);
    puts("PASS: production bank release/teardown: NULL, bounds, underflow and repeated teardown (ASan/UBSan)");
}
'''
    test = work / 'test.c'
    test.write_text(fixture)
    executable = work / 'test'
    subprocess.run([os.environ.get('CC', 'clang'), '-std=c11', '-Wall', '-Wextra', '-Werror',
                    '-fsanitize=address,undefined', '-O1', '-g', str(test), '-o', str(executable)], check=True)
    subprocess.run([str(executable)], check=True,
                   env={**os.environ, 'ASAN_OPTIONS': 'abort_on_error=1', 'UBSAN_OPTIONS': 'halt_on_error=1'})
