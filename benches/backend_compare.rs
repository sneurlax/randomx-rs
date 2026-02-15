use std::{env, time::Instant};

use randomx_rs::{RandomXBackend, RandomXCache, RandomXDataset, RandomXError, RandomXFlag, RandomXVM};

struct BenchCase {
    name: &'static str,
    backend: RandomXBackend,
    full_memory: bool,
}

struct BenchResult {
    name: &'static str,
    cache_ms: f64,
    dataset_ms: Option<f64>,
    hash_ms: f64,
    hashes: usize,
}

const CASES: &[BenchCase] = &[
    BenchCase {
        name: "native-light",
        backend: RandomXBackend::Native,
        full_memory: false,
    },
    BenchCase {
        name: "pure-light",
        backend: RandomXBackend::PureRust,
        full_memory: false,
    },
    BenchCase {
        name: "native-full",
        backend: RandomXBackend::Native,
        full_memory: true,
    },
    BenchCase {
        name: "pure-full",
        backend: RandomXBackend::PureRust,
        full_memory: true,
    },
];

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = env::args().skip(1).collect::<Vec<_>>();
    let quick = args.iter().any(|arg| arg == "--quick");
    let iterations = env::var("RANDOMX_RS_BENCH_ITERATIONS")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(if quick { 1 } else { 4 });

    let key = b"benchmark key 000";
    let inputs = [
        b"This is a test".as_slice(),
        b"Lorem ipsum dolor sit amet".as_slice(),
        b"sed do eiusmod tempor incididunt ut labore et dolore magna aliqua".as_slice(),
    ];
    let flags = RandomXFlag::get_recommended_flags() | RandomXFlag::FLAG_V2;

    println!(
        "RandomX backend benchmark ({} iterations x {} inputs, flags: recommended + FLAG_V2)",
        iterations,
        inputs.len()
    );
    println!(
        "{:<16} {:>12} {:>12} {:>12} {:>12}",
        "case", "cache_ms", "dataset_ms", "hash_ms", "hashes/s"
    );

    for case in CASES {
        let result = benchmark_case(case, flags, key, &inputs, iterations)?;
        let hashes_per_second = result.hashes as f64 / (result.hash_ms / 1000.0);
        let dataset_ms = result
            .dataset_ms
            .map(|value| format!("{value:.1}"))
            .unwrap_or_else(|| "-".to_string());

        println!(
            "{:<16} {:>12.1} {:>12} {:>12.1} {:>12.2}",
            result.name,
            result.cache_ms,
            dataset_ms,
            result.hash_ms,
            hashes_per_second
        );
    }

    Ok(())
}

fn benchmark_case(
    case: &BenchCase,
    base_flags: RandomXFlag,
    key: &[u8],
    inputs: &[&[u8]],
    iterations: usize,
) -> Result<BenchResult, RandomXError> {
    let cache_start = Instant::now();
    let cache = RandomXCache::new_with_backend(case.backend, base_flags, key)?;
    let cache_ms = cache_start.elapsed().as_secs_f64() * 1000.0;

    let dataset_ms;
    let vm_flags;
    let vm;

    if case.full_memory {
        let dataset_start = Instant::now();
        let dataset = RandomXDataset::new_with_backend(case.backend, base_flags, cache.clone(), 0)?;
        dataset_ms = Some(dataset_start.elapsed().as_secs_f64() * 1000.0);
        vm_flags = base_flags | RandomXFlag::FLAG_FULL_MEM;
        vm = RandomXVM::new_with_backend(case.backend, vm_flags, None, Some(dataset))?;
    } else {
        dataset_ms = None;
        vm_flags = base_flags;
        vm = RandomXVM::new_with_backend(case.backend, vm_flags, Some(cache), None)?;
    }

    let hash_start = Instant::now();
    let mut hashes = 0usize;
    for _ in 0..iterations {
        for input in inputs {
            let _ = vm.calculate_hash(input)?;
            hashes += 1;
        }
    }
    let hash_ms = hash_start.elapsed().as_secs_f64() * 1000.0;

    Ok(BenchResult {
        name: case.name,
        cache_ms,
        dataset_ms,
        hash_ms,
        hashes,
    })
}
