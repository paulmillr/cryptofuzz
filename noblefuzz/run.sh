#!/usr/bin/env bash

set -Eeuo pipefail

repository_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repository_root"

required_variables=(FUZZ_MAX_LEN FUZZ_SEED NOBLE_MODULE NOBLE_REPOSITORY NOBLE_SOURCE_PACKAGE NOBLE_SOURCE_SHA NOBLE_SOURCE_DIR)
for variable in "${required_variables[@]}"; do
    if [[ -z "${!variable:-}" ]]; then
        echo "Missing required environment variable: $variable" >&2
        exit 1
    fi
done

case "$NOBLE_MODULE" in
    noble-hashes)
        default_total_time=1800
        phases=(digest addons kdfs argon2 stateful)
        shares=(20 25 25 15 15)
        operations=(Digest 'SHA3Addons,BLAKE1,Utils,ESKDF,WebCrypto' 'HMAC,HKDF,PBKDF2,Scrypt' Argon2 'StatefulHash,NegativeHash')
        corpus_names=(fuzz-corpus-digest fuzz-corpus-addons fuzz-corpus-kdfs fuzz-corpus-argon2 fuzz-corpus-stateful)
        ;;
    noble-ciphers)
        default_total_time=1800
        phases=(ciphers)
        shares=(100)
        operations=('SymmetricEncrypt,SymmetricDecrypt')
        corpus_names=(fuzz-corpus)
        ;;
    noble-curves)
        default_total_time=3600
        phases=(fast protocols pairing)
        shares=(55 30 15)
        operations=('ECC,ECDH,ECDSA,Schnorr,BLS,field' 'ECDSA_DER,EdDSA_Variants,PrimeOrderGroup,HashToCurve_All,OPRF,FROST,BLS_Extended,Poseidon_FFT,WebCrypto' 'BLS_Pairing,BLS_FinalExp')
        corpus_names=(fuzz-corpus fuzz-corpus-protocols fuzz-corpus-pairing)
        ;;
    noble-post-quantum)
        default_total_time=3600
        phases=(general slh-dsa)
        shares=(80 20)
        operations=('KEM,ML-DSA,Falcon' SLH-DSA)
        corpus_names=(fuzz-corpus fuzz-corpus-slh-dsa)
        ;;
    noble-secp256k1)
        default_total_time=1800
        phases=(fast)
        shares=(100)
        operations=('ECC,ECDH,ECDSA,Schnorr')
        corpus_names=(fuzz-corpus)
        ;;
    noble-ed25519)
        default_total_time=1800
        phases=(fast)
        shares=(100)
        operations=('ECC,EdDSA')
        corpus_names=(fuzz-corpus)
        ;;
    *)
        echo "noblefuzz does not support module: $NOBLE_MODULE" >&2
        exit 1
        ;;
esac

fuzz_total_time="${FUZZ_TOTAL_TIME:-$default_total_time}"
per_input_timeout="${FUZZ_PER_INPUT_TIMEOUT:-600}"
worker_spec="${NOBLEFUZZ_WORKERS:-auto}"
guidance_workers="${NOBLEFUZZ_GUIDANCE_WORKERS:-auto}"
coverage_seconds="${NOBLEFUZZ_COVERAGE_SECONDS:-10}"
idle_seconds="${NOBLEFUZZ_IDLE_SECONDS:-auto}"
for value_name in FUZZ_MAX_LEN fuzz_total_time per_input_timeout; do
    value="${!value_name}"
    if [[ ! "$value" =~ ^[1-9][0-9]*$ ]]; then
        echo "$value_name must be a positive integer, got: $value" >&2
        exit 1
    fi
done
if [[ ! "$FUZZ_SEED" =~ ^([1-9][0-9]*|0[xX][0-9a-fA-F]{1,64})$ ]] || [[ "$FUZZ_SEED" =~ ^0[xX]0+$ ]]; then
    echo "FUZZ_SEED must be a positive decimal or 0x-prefixed hexadecimal integer of at most 256 bits, got: $FUZZ_SEED" >&2
    exit 1
fi
if [[ ! "$coverage_seconds" =~ ^[0-9]+$ ]]; then
    echo "NOBLEFUZZ_COVERAGE_SECONDS must be a non-negative integer, got: $coverage_seconds" >&2
    exit 1
fi
if [[ "$guidance_workers" != "auto" && ! "$guidance_workers" =~ ^[0-9]+$ ]]; then
    echo "NOBLEFUZZ_GUIDANCE_WORKERS must be 'auto' or a non-negative integer, got: $guidance_workers" >&2
    exit 1
fi
if [[ "$idle_seconds" == "auto" ]]; then
    if (( fuzz_total_time >= 600 )); then
        idle_seconds=300
    else
        idle_seconds=0
    fi
fi
if [[ ! "$idle_seconds" =~ ^[0-9]+$ ]]; then
    echo "NOBLEFUZZ_IDLE_SECONDS must be 'auto' or a non-negative integer, got: $idle_seconds" >&2
    exit 1
fi
if (( fuzz_total_time < 20 )); then
    echo "FUZZ_TOTAL_TIME must be at least 20 seconds" >&2
    exit 1
fi

output_directory="${NOBLEFUZZ_OUTPUT_DIR:-}"
path_in_output() {
    if [[ -n "$output_directory" ]]; then
        echo "$output_directory/$1"
    else
        echo "$1"
    fi
}
artifact_directory="$(path_in_output fuzz-artifacts)"
metadata_file="$artifact_directory/run-metadata.txt"
mkdir -p "$artifact_directory"

phase_times=()
assigned=0
for ((index = 0; index < ${#phases[@]}; index++)); do
    if (( index == ${#phases[@]} - 1 )); then
        seconds=$((fuzz_total_time - assigned))
    else
        seconds=$((fuzz_total_time * shares[index] / 100))
        assigned=$((assigned + seconds))
    fi
    phase_times+=("$seconds")
done

{
    echo "engine=noblefuzz"
    echo "engine_version=2"
    echo "repository=$NOBLE_REPOSITORY"
    echo "source_package=$NOBLE_SOURCE_PACKAGE"
    echo "source_sha=$NOBLE_SOURCE_SHA"
    echo "module=$NOBLE_MODULE"
    echo "seed=$FUZZ_SEED"
    echo "max_total_time=$fuzz_total_time"
    echo "max_len=$FUZZ_MAX_LEN"
    echo "per_input_timeout=$per_input_timeout"
    echo "workers=$worker_spec"
    echo "guidance_workers=$guidance_workers"
    echo "coverage_seconds=$coverage_seconds"
    echo "idle_seconds=$idle_seconds"
    for ((index = 0; index < ${#phases[@]}; index++)); do
        phase="${phases[index]}"
        echo "${phase}_corpus=$(path_in_output "${corpus_names[index]}")"
        echo "${phase}_max_total_time=${phase_times[index]}"
        echo "${phase}_operations=${operations[index]}"
    done
} > "$metadata_file"

announce() {
    echo "$1"
    if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
        echo "$1" >> "$GITHUB_STEP_SUMMARY"
    fi
}

run_phase() {
    local phase="$1"
    local corpus="$2"
    local seconds="$3"
    announce "noblefuzz $NOBLE_MODULE phase '$phase' for up to $seconds seconds with workers=$worker_spec guidance=$guidance_workers"
    local extra_args=()
    if (( coverage_seconds > 0 )); then
        extra_args+=(--coverage-seconds "$coverage_seconds")
    fi
    if (( idle_seconds > 0 )); then
        extra_args+=(--idle-seconds "$idle_seconds")
    fi
    node --no-warnings noblefuzz/cli.mjs fuzz \
        --project "$NOBLE_MODULE" \
        --phase "$phase" \
        --seconds "$seconds" \
        --seed "$FUZZ_SEED" \
        --workers "$worker_spec" \
        --guidance-workers "$guidance_workers" \
        --max-len "$FUZZ_MAX_LEN" \
        --timeout "$per_input_timeout" \
        --corpus "$corpus" \
        --artifacts "$artifact_directory" \
        "${extra_args[@]}" \
        --source-dir "$NOBLE_SOURCE_DIR"
}

announce "Fuzzing $NOBLE_SOURCE_PACKAGE at $NOBLE_SOURCE_SHA with noblefuzz seed $FUZZ_SEED (budget ${fuzz_total_time}s)"
remaining_time="$fuzz_total_time"
remaining_share=100
for ((index = 0; index < ${#phases[@]}; index++)); do
    if (( index == ${#phases[@]} - 1 )); then
        budget="$remaining_time"
    else
        budget=$((remaining_time * shares[index] / remaining_share))
    fi
    if (( budget < 1 )); then
        budget=1
    fi
    phase_start="$(date +%s)"
    run_phase "${phases[index]}" "$(path_in_output "${corpus_names[index]}")" "$budget"
    phase_elapsed=$(( $(date +%s) - phase_start ))
    remaining_time=$(( remaining_time - phase_elapsed ))
    if (( remaining_time < 1 )); then
        remaining_time=1
    fi
    remaining_share=$(( remaining_share - shares[index] ))
done
