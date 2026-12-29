//! Match a whole block device to the selected USB incarnation, never a caller path.
use crate::inventory::{Identity, attribute, io_error, read};
use knightbus_core::{
    Error, Result,
    platform::{StoragePlan, single_disk},
};
use std::{
    fs::{self, File},
    os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

// /sys/block contains whole disks, unlike /sys/class/block which includes partitions.
const BLOCK_ROOT: &str = "/sys/block";
const MAX_DISKS: usize = 1024;
const MAX_PARTITIONS: usize = 256;
const MAX_MOUNTINFO_BYTES: usize = 4 * 1024 * 1024;
// The third field in /proc/self/mountinfo is the kernel major:minor pair.
const MOUNT_DEVICE_FIELD: usize = 2;

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Disk {
    sysfs: PathBuf,
    number: libc::dev_t,
    // The kernel changes diskseq even on a media change within the same reader.
    sequence: u64,
    partitions: Vec<(libc::dev_t, u64)>,
}

fn number(dev: &str) -> Result<libc::dev_t> {
    let (major, minor) = dev.trim().split_once(':').ok_or(Error::Invalid)?;
    let major = major.parse().map_err(|_| Error::Invalid)?;
    let minor = minor.parse().map_err(|_| Error::Invalid)?;
    Ok(libc::makedev(major, minor))
}

fn selected_disk(usb: &Path, paths: impl Iterator<Item = Result<PathBuf>>) -> Result<PathBuf> {
    // Component-aware matching excludes similarly numbered ports (1-1 vs 1-10).
    single_disk(paths.filter_map(|item| match item {
        Ok(path) if !path.starts_with(usb) => None,
        other => Some(other),
    }))?
}

fn check_mounts(disk: &Disk, mounts: &[u8]) -> Result<()> {
    for line in mounts
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
    {
        let device = line
            .split(|byte| *byte == b' ')
            .nth(MOUNT_DEVICE_FIELD)
            .ok_or(Error::Invalid)?;
        let device = number(std::str::from_utf8(device).map_err(|_| Error::Invalid)?)?;
        if device == disk.number || disk.partitions.iter().any(|(id, _)| *id == device) {
            return Err(Error::Denied);
        }
    }
    Ok(())
}

fn partitions(sysfs: &Path) -> Result<Vec<(libc::dev_t, u64)>> {
    let mut found = Vec::new();
    for entry in fs::read_dir(sysfs).map_err(io_error)? {
        let entry = entry.map_err(io_error)?;
        if !entry.file_type().map_err(io_error)?.is_dir() {
            continue;
        }
        let path = entry.path();
        if path.join("partition").try_exists().map_err(io_error)? {
            if found.len() == MAX_PARTITIONS {
                return Err(Error::Exhausted);
            }
            found.push((
                number(&attribute(&path, "dev")?)?,
                entry.metadata().map_err(io_error)?.ino(),
            ));
        }
    }
    found.sort_unstable();
    Ok(found)
}

pub(super) fn inspect(id: &Identity) -> Result<Disk> {
    let usb = id.path.canonicalize().map_err(io_error)?;
    let paths = fs::read_dir(BLOCK_ROOT)
        .map_err(io_error)?
        .enumerate()
        .map(|(index, entry)| {
            if index >= MAX_DISKS {
                return Err(Error::Exhausted);
            }
            entry
                .map_err(io_error)?
                .path()
                .canonicalize()
                .map_err(io_error)
        });
    let sysfs = selected_disk(&usb, paths)?;
    let sequence = attribute(&sysfs, "diskseq")?
        .trim()
        .parse()
        .map_err(|_| Error::Invalid)?;
    if sequence == 0 || !id.present() {
        return Err(Error::NotFound);
    }
    let disk = Disk {
        partitions: partitions(&sysfs)?,
        number: number(&attribute(&sysfs, "dev")?)?,
        sysfs,
        sequence,
    };
    // Early, read-only rejection. The exclusive open at handoff is authoritative.
    check_mounts(
        &disk,
        &read(Path::new("/proc/self/mountinfo"), MAX_MOUNTINFO_BYTES)?,
    )?;
    Ok(disk)
}

impl Disk {
    /// O_EXCL on the whole block device fails if a partition is mounted or
    /// claimed (including holders in another mount namespace). Keep the file
    /// alive through driver detach so a local automounter cannot win a race.
    pub(super) fn claim(&self, id: &Identity) -> Result<File> {
        let name = self.sysfs.file_name().ok_or(Error::Invalid)?;
        let file = File::options()
            .read(true)
            .custom_flags(libc::O_EXCL | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(Path::new("/dev").join(name))
            .map_err(|e| {
                if e.raw_os_error() == Some(libc::EBUSY) {
                    Error::Denied
                } else {
                    io_error(e)
                }
            })?;
        let metadata = file.metadata().map_err(io_error)?;
        if !metadata.file_type().is_block_device()
            || metadata.rdev() != self.number
            || inspect(id)? != *self
        {
            return Err(Error::State);
        }
        Ok(file)
    }
}

pub(super) fn plan(id: Identity) -> Result<StoragePlan> {
    let disk = inspect(&id)?;
    let selected = id.clone();
    Ok(StoragePlan::new(
        disk,
        move || inspect(&selected),
        move |disk, _| disk.claim(&id).map(drop),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_one_disk_below_the_exact_usb_port_is_eligible() {
        let usb = Path::new("/sys/devices/1-1");
        let other = PathBuf::from("/sys/devices/1-10/block/sda");
        let first = usb.join("1-1:1.0/host0/block/sdb");
        let second = usb.join("1-1:1.0/host0/block/sdc");
        assert_eq!(
            selected_disk(usb, [Ok(other.clone())].into_iter()),
            Err(Error::NotFound)
        );
        assert_eq!(
            selected_disk(usb, [Ok(first.clone()), Ok(other)].into_iter()),
            Ok(first.clone())
        );
        assert_eq!(
            selected_disk(usb, [Ok(first.clone()), Ok(second)].into_iter()),
            Err(Error::Unsupported)
        );
        assert!(selected_disk(usb, [Ok(first), Err(Error::Unavailable)].into_iter()).is_err());
    }

    #[test]
    fn mounted_partitions_and_whole_disks_are_not_candidates() {
        let disk = Disk {
            sysfs: "/sys/block/sda".into(),
            number: libc::makedev(8, 0),
            sequence: 1,
            partitions: vec![(libc::makedev(8, 1), 42)],
        };
        assert_eq!(check_mounts(&disk, b"1 2 8:10 / /other\n"), Ok(()));
        for mounted in [b"1 2 8:0 / /mnt", b"1 2 8:1 / /mnt"] {
            assert_eq!(check_mounts(&disk, mounted), Err(Error::Denied));
        }
        assert_eq!(check_mounts(&disk, b"invalid"), Err(Error::Invalid));
    }

    #[test]
    fn block_identity_requires_both_kernel_numbers() {
        assert_eq!(number("8:16\n"), Ok(libc::makedev(8, 16)));
        for value in ["sda", "8", "1:-1", "8:0:1"] {
            assert_eq!(number(value), Err(Error::Invalid));
        }
    }
}
