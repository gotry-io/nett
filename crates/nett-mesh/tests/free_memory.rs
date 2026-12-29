//! On macOS the system allocator keeps the pages it freed, and they count in the process's physical
//! footprint. The nett service starts with the allocator set to give them back, and tells it to
//! periodically, as Go's runtime scavenger does for a Go program (architecture.md section 13.1). A
//! process of its own, so that no other test adds to its memory.
#![cfg(target_os = "macos")]

/// This process's physical footprint, in KiB: what Activity Monitor shows and the budget counts.
#[allow(unsafe_code)]
fn footprint_kib() -> u64 {
    let mut info = std::mem::MaybeUninit::<libc::rusage_info_v2>::zeroed();
    // SAFETY: the kernel writes a `rusage_info_v2` into the buffer it is given, which is one
    let rc = unsafe {
        libc::proc_pid_rusage(
            libc::getpid(),
            libc::RUSAGE_INFO_V2,
            info.as_mut_ptr().cast(),
        )
    };
    assert_eq!(rc, 0, "proc_pid_rusage");
    // SAFETY: filled by the call above, which succeeded
    unsafe { info.assume_init() }.ri_phys_footprint / 1024
}

/// What may stay after a burst: the pages the buffers still in use lie on, 1.3 MB on macOS 15 and
/// 1.7 MB on macOS 27. Without the service's settings macOS 27 keeps the whole burst, and without a
/// release macOS 15 keeps 4.8 MB.
const KEPT_KIB: u64 = 3 * 1024;

#[test]
fn freed_heap_pages_go_back_to_the_system() {
    use nett_mesh::macos::ALLOCATOR;
    // The allocator reads its settings when a process starts: run this test again with the service's
    if ALLOCATOR
        .iter()
        .any(|(name, value)| std::env::var(name).ok().as_deref() != Some(value))
    {
        let run = std::process::Command::new(std::env::current_exe().expect("this test program"))
            .args(["--exact", "freed_heap_pages_go_back_to_the_system"])
            .envs(ALLOCATOR)
            .output()
            .expect("run again");
        let output = String::from_utf8_lossy(&run.stdout);
        assert!(run.status.success(), "{output}");
        assert!(output.contains("1 passed"), "{output}");
        return;
    }
    let before = footprint_kib();
    // What a burst of traffic leaves behind: buffers of the sizes packets, TLS records and
    // transport queues use, freed but for a few that keep pages of each region in use
    let sizes = [1500, 4096, 16 * 1024, 64 * 1024];
    let burst: Vec<Vec<u8>> = (0..2048)
        .map(|i| vec![0x5a; sizes[i % sizes.len()]])
        .collect();
    let peak = footprint_kib().saturating_sub(before);
    assert!(peak > 10 * KEPT_KIB, "the burst took only {peak} KiB");
    let kept: Vec<Vec<u8>> = burst
        .into_iter()
        .enumerate()
        .filter_map(|(i, b)| (i % 32 == 0).then_some(b))
        .collect();
    nett_mesh::macos::release_free_memory();
    let after = footprint_kib().saturating_sub(before);
    assert!(
        after < KEPT_KIB,
        "{after} KiB still held of {peak} KiB after the release"
    );
    drop(kept);
}
