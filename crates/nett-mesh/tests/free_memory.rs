//! On macOS the system allocator keeps the pages it freed, and they count in the process's physical
//! footprint until it is told to hand them back: the daemon does so periodically, as Go's runtime
//! scavenger does for a Go program (design/userspace.md section 6). A process of its own, so that
//! no other test adds to its memory.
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

#[test]
fn freed_heap_pages_go_back_to_the_system() {
    let before = footprint_kib();
    // What a burst of traffic leaves behind: buffers of the sizes packets, TLS records and
    // transport queues use, freed but for a few that keep pages of each region in use
    let sizes = [1500, 4096, 16 * 1024, 64 * 1024];
    let burst: Vec<Vec<u8>> = (0..2048)
        .map(|i| vec![0x5a; sizes[i % sizes.len()]])
        .collect();
    let kept: Vec<Vec<u8>> = burst
        .into_iter()
        .enumerate()
        .filter_map(|(i, b)| (i % 32 == 0).then_some(b))
        .collect();
    // Measured on macOS 15: about 4.8 MB held, down to the 1.4 MB still in use after a release
    let held = footprint_kib().saturating_sub(before);
    assert!(
        held > 3 * 1024,
        "the allocator held only {held} KiB of the freed buffers"
    );
    nett_mesh::macos::release_free_memory();
    let after = footprint_kib().saturating_sub(before);
    assert!(
        after < held / 2,
        "{after} KiB still held of {held} KiB after the release"
    );
    drop(kept);
}
