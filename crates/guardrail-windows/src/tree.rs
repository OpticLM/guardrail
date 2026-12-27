//! Going through a directory tree.

#![cfg(windows)]

use std::fs::{self, DirEntry};
use std::io;
use std::num::NonZero;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::thread;

use windows_sys::Win32::Foundation::ERROR_CANT_ACCESS_FILE;

/// Call `visit` with `root` and everything beneath it, a directory before what
/// it holds, and whether it is a directory. Goes on after an error, and returns
/// the first.
///
/// Symbolic links and junctions are passed by: what they lead to is where rules
/// about its own path apply.
pub(crate) fn walk(
    root: &Path,
    visit: impl Fn(&Path, bool) -> io::Result<()> + Sync,
) -> io::Result<()> {
    let failure = Mutex::new(None);
    let heed = |path: &Path, err: io::Error| {
        // Something else may be removing files, and nothing opens the file of a
        // Unix socket.
        if err.kind() != io::ErrorKind::NotFound
            && err.raw_os_error() != Some(ERROR_CANT_ACCESS_FILE as i32)
        {
            let mut failure = failure.lock().unwrap_or_else(PoisonError::into_inner);
            failure.get_or_insert_with(|| at(path, err));
        }
    };
    let enter = |path: PathBuf, directory: bool| {
        if let Err(err) = visit(&path, directory) {
            heed(&path, err);
        }
        directory.then_some(path)
    };
    let list = |dir: &PathBuf| {
        let deeper = |entry: io::Result<DirEntry>| {
            let entry = entry?;
            let kind = entry.file_type()?;
            io::Result::Ok(match kind.is_symlink() {
                true => None,
                false => enter(entry.path(), kind.is_dir()),
            })
        };
        let entries = fs::read_dir(dir).map(|entries| entries.map(deeper).collect::<Vec<_>>());
        let entries = entries.unwrap_or_else(|err| vec![Err(err)]);
        let each = entries.into_iter();
        each.filter_map(|entry| {
            entry.unwrap_or_else(|err| {
                heed(dir, err);
                None
            })
        })
        .collect::<Vec<_>>()
    };

    let threads = thread::available_parallelism().map_or(1, NonZero::get);
    let mut level = Vec::from_iter(enter(root.to_owned(), root.is_dir()));
    while !level.is_empty() {
        let share = level.len().div_ceil(threads);
        level = thread::scope(|scope| {
            let workers: Vec<_> = level
                .chunks(share)
                .map(|dirs| scope.spawn(|| dirs.iter().flat_map(list).collect::<Vec<_>>()))
                .collect();
            let deeper = workers.into_iter().map(|worker| worker.join().unwrap());
            deeper.flatten().collect()
        });
    }
    let failure = failure.into_inner().unwrap_or_else(PoisonError::into_inner);
    failure.map_or(Ok(()), Err)
}

/// `err`, which came of something done to `path`, saying so.
pub(crate) fn at(path: &Path, err: io::Error) -> io::Error {
    io::Error::new(err.kind(), format!("{}: {err}", path.display()))
}
