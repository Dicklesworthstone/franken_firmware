use super::*;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);

fn scratch() -> PathBuf {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("wall clock")
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "ffw-staging-{}-{stamp}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    DirBuilder::new()
        .mode(0o700)
        .create(&path)
        .expect("scratch");
    path
}

#[test]
fn bounded_files_survive_reopen_and_only_one_owner_holds_them() {
    let path = scratch().join("stage");
    let mut stage = FileStaging::create_new(&path, 1024).expect("create");
    assert_eq!(stage.capacity(), 1024);
    assert_eq!(stage.manifest(), Ok(None));
    assert_eq!(stage.staged_len(), Ok(0));
    assert_eq!(
        FileStaging::open_existing(&path).err(),
        Some(UpdateError::StagingIo)
    );

    let manifest = vec![0x5a; MAX_MANIFEST];
    stage.put_manifest(&manifest).expect("bounded manifest");
    stage.write(0, b"payload").expect("write");
    stage.write(7, b" suffix").expect("append");
    stage.sync().expect("sync all names and bytes");
    drop(stage);

    let mut stage = FileStaging::open_existing(&path).expect("reopen");
    assert_eq!(stage.capacity(), 1024);
    assert_eq!(stage.manifest(), Ok(Some(manifest)));
    assert_eq!(stage.staged_len(), Ok(14));
    let mut output = [0xee; 20];
    assert_eq!(stage.read_at(0, &mut output), Ok(14));
    assert_eq!(&output[..14], b"payload suffix");
    assert_eq!(&output[14..], &[0xee; 6]);
    assert_eq!(stage.read_at(usize::MAX, &mut output), Ok(0));
    assert_eq!(stage.read_at(0, &mut []), Ok(0));

    let inode = std::fs::metadata(path.join(HEADER_NAME))
        .expect("header metadata")
        .ino();
    stage.reset().expect("reset in place");
    stage.sync().expect("sync reset");
    assert_eq!(stage.staged_len(), Ok(0));
    assert_eq!(stage.manifest(), Ok(None));
    assert_eq!(
        std::fs::metadata(path.join(HEADER_NAME))
            .expect("metadata")
            .ino(),
        inode
    );
    assert_eq!(
        FileStaging::open_existing(&path).err(),
        Some(UpdateError::StagingIo)
    );
    drop(stage);
    FileStaging::open_existing(&path).expect("dropping owner releases locks");
}

#[test]
fn caller_bounds_errors_preserve_bytes_and_do_not_poison_the_store() {
    let path = scratch().join("stage");
    let mut stage = FileStaging::create_new(&path, 8).expect("create");
    stage.put_manifest(b"manifest").expect("manifest");
    stage.write(0, b"abcd").expect("write");
    stage.sync().expect("sync");
    assert_eq!(stage.write(5, b"x"), Err(UpdateError::StagingGap));
    assert_eq!(
        stage.write(4, b"12345"),
        Err(UpdateError::InsufficientCapacity)
    );
    assert_eq!(stage.truncate(5), Err(UpdateError::StagingGap));
    assert_eq!(stage.put_manifest(&[]), Err(UpdateError::ManifestTooShort));
    assert_eq!(
        stage.put_manifest(&[0; MAX_MANIFEST + 1]),
        Err(UpdateError::ManifestTooLong)
    );
    assert!(!stage.is_poisoned());
    assert_eq!(stage.manifest(), Ok(Some(b"manifest".to_vec())));
    assert_eq!(stage.staged_len(), Ok(4));
    let mut out = [0; 4];
    assert_eq!(stage.read_at(0, &mut out), Ok(4));
    assert_eq!(&out, b"abcd");
    stage.truncate(2).expect("shrink");
    stage.write(2, b"XY").expect("resume at shrink");
    stage.sync().expect("sync");
    assert_eq!(stage.read_at(0, &mut out), Ok(4));
    assert_eq!(&out, b"abXY");
}

#[test]
fn creation_never_adopts_an_existing_path_and_bad_capacity_creates_nothing() {
    let root = scratch();
    let empty = root.join("bad-capacity");
    assert_eq!(
        FileStaging::create_new(&empty, 0).err(),
        Some(UpdateError::InsufficientCapacity)
    );
    assert!(!empty.exists());
    let foreign = root.join("foreign");
    std::fs::write(&foreign, b"foreign bytes").expect("foreign file");
    assert_eq!(
        FileStaging::create_new(&foreign, 8).err(),
        Some(UpdateError::StagingIo)
    );
    assert_eq!(
        std::fs::read(&foreign).expect("unchanged"),
        b"foreign bytes"
    );
    let stage = root.join("stage");
    drop(FileStaging::create_new(&stage, 8).expect("create"));
    let header = std::fs::read(stage.join(HEADER_NAME)).expect("header");
    assert_eq!(
        FileStaging::create_new(&stage, 100).err(),
        Some(UpdateError::StagingIo)
    );
    assert_eq!(
        std::fs::read(stage.join(HEADER_NAME)).expect("unchanged"),
        header
    );
    assert_eq!(
        FileStaging::open_existing(&stage)
            .expect("still opens")
            .capacity(),
        8
    );
}

#[test]
fn every_header_byte_and_noncanonical_file_length_are_rejected_without_repair() {
    let root = scratch();
    let good = encode_header(64);
    let mut cases: Vec<Vec<u8>> = (0..HEADER_BYTES)
        .map(|at| {
            let mut bytes = good.to_vec();
            bytes[at] ^= 1;
            bytes
        })
        .collect();
    cases.push(Vec::new());
    cases.push(good[..HEADER_BYTES - 1].to_vec());
    cases.push([good.to_vec(), vec![0]].concat());
    cases.push(encode_header(0).to_vec());
    for (index, bytes) in cases.iter().enumerate() {
        let path = root.join(format!("case-{index}"));
        drop(FileStaging::create_new(&path, 64).expect("create fixture"));
        std::fs::write(path.join(HEADER_NAME), bytes).expect("corrupt header");
        assert_eq!(
            FileStaging::open_existing(&path).err(),
            Some(UpdateError::StagingIo),
            "case {index}"
        );
        assert_eq!(
            std::fs::read(path.join(HEADER_NAME)).expect("unchanged"),
            *bytes
        );
    }
}

#[test]
fn oversized_files_are_bounded_before_reading_and_live_corruption_poison_latches() {
    let root = scratch();
    for (name, len) in [(MANIFEST_NAME, MAX_MANIFEST + 1), (ARTIFACT_NAME, 9)] {
        let path = root.join(name);
        drop(FileStaging::create_new(&path, 8).expect("create"));
        let bytes = vec![0x33; len];
        std::fs::write(path.join(name), &bytes).expect("oversize");
        assert_eq!(
            FileStaging::open_existing(&path).err(),
            Some(UpdateError::StagingIo)
        );
        assert_eq!(std::fs::read(path.join(name)).expect("unchanged"), bytes);
    }
    let path = root.join("live");
    let mut stage = FileStaging::create_new(&path, 8).expect("create");
    stage
        .artifact
        .set_len(9)
        .expect("uncooperative external corruption fixture");
    assert_eq!(stage.staged_len(), Err(UpdateError::StagingIo));
    assert!(stage.is_poisoned());
    assert_eq!(stage.sync(), Err(UpdateError::StagingPoisoned));
    assert_eq!(stage.reset(), Err(UpdateError::StagingPoisoned));
    assert_eq!(stage.manifest(), Err(UpdateError::StagingPoisoned));
}

#[test]
fn symlinks_special_files_and_hard_link_aliases_are_not_staging_storage() {
    let root = scratch();
    let path = root.join("stage");
    drop(FileStaging::create_new(&path, 64).expect("create"));
    let directory_alias = root.join("directory-alias");
    std::os::unix::fs::symlink(&path, &directory_alias).expect("directory symlink");
    assert_eq!(
        FileStaging::open_existing(&directory_alias).err(),
        Some(UpdateError::StagingIo)
    );
    std::fs::hard_link(path.join(ARTIFACT_NAME), root.join("payload-alias"))
        .expect("additional payload link");
    assert_eq!(
        FileStaging::open_existing(&path).err(),
        Some(UpdateError::StagingIo)
    );

    let bad = root.join("linked-manifest");
    std::fs::create_dir(&bad).expect("fixture directory");
    std::fs::write(bad.join(HEADER_NAME), encode_header(64)).expect("header");
    std::fs::write(bad.join(ARTIFACT_NAME), []).expect("payload");
    let target = root.join("foreign-manifest");
    std::fs::write(&target, b"foreign").expect("foreign");
    std::os::unix::fs::symlink(&target, bad.join(MANIFEST_NAME)).expect("manifest alias");
    assert_eq!(
        FileStaging::open_existing(&bad).err(),
        Some(UpdateError::StagingIo)
    );
    assert_eq!(std::fs::read(&target).expect("unchanged"), b"foreign");

    let special = root.join("directory-payload");
    std::fs::create_dir(&special).expect("fixture directory");
    std::fs::write(special.join(HEADER_NAME), encode_header(64)).expect("header");
    std::fs::write(special.join(MANIFEST_NAME), []).expect("manifest");
    std::fs::create_dir(special.join(ARTIFACT_NAME)).expect("not a payload file");
    assert_eq!(
        FileStaging::open_existing(&special).err(),
        Some(UpdateError::StagingIo)
    );
}

#[test]
fn real_write_and_read_failures_latch_until_reopen_without_retrying_sync() {
    let path = scratch().join("stage");
    let mut stage = FileStaging::create_new(&path, 64).expect("create");
    stage.put_manifest(b"manifest").expect("manifest");
    stage.write(0, b"original").expect("payload");
    stage.sync().expect("sync");
    // Replace only this test's private handle with a read-only descriptor. The
    // kernel, not a mock, refuses the write. The header ownership lock stays held.
    stage.artifact = File::open(path.join(ARTIFACT_NAME)).expect("read-only fixture");
    assert_eq!(stage.write(0, b"changed!"), Err(UpdateError::StagingIo));
    assert_eq!(stage.write(0, b"again"), Err(UpdateError::StagingPoisoned));
    assert_eq!(stage.sync(), Err(UpdateError::StagingPoisoned));
    assert_eq!(stage.truncate(0), Err(UpdateError::StagingPoisoned));
    assert_eq!(
        stage.read_at(0, &mut [0; 8]),
        Err(UpdateError::StagingPoisoned)
    );
    assert_eq!(
        std::fs::read(path.join(ARTIFACT_NAME)).expect("unchanged"),
        b"original"
    );
    drop(stage);

    let mut stage = FileStaging::open_existing(&path).expect("reopen");
    assert!(!stage.is_poisoned());
    stage.artifact = OpenOptions::new()
        .write(true)
        .open(path.join(ARTIFACT_NAME))
        .expect("write-only fixture");
    assert_eq!(stage.read_at(0, &mut [0; 8]), Err(UpdateError::StagingIo));
    assert_eq!(stage.sync(), Err(UpdateError::StagingPoisoned));
}
