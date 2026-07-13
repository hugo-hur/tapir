// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

// tapir.cpp — FUSE3 mount of a tar tape archive.
//
// A thin adapter over TapeVolume (tape_volume.hpp): the op table below maps each
// kernel request to a TapeVolume method — the session that owns the Tape, Index and
// WriterThread — plus FUSE-only glue: struct-stat translation, the hidden /.tapir
// virtual directory, and the fi->fh <-> write-handle mapping. All the real open/
// read/write/sync orchestration lives in libtapir's TapeVolume, so mktapir/tfsck and
// external programs can drive a tape the same way with no FUSE mount.

#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <fuse.h>

#include "index.hpp"
#include "tape_volume.hpp"

#include <algorithm>
#include <cerrno>
#include <clocale>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <string>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

static_assert(FUSE_USE_VERSION >= 30, "tapir requires the libfuse 3 API");

using namespace tapir;

namespace
{
    TapeVolume *g_vol = nullptr; // the mounted session (owns Tape/Index/WriterThread)
    uid_t  g_uid = 0;
    gid_t  g_gid = 0;
    time_t g_mtime = 0;          // mount time — atime/ctime and directory mtimes

    // ── struct stat translation ─────────────────────────────────────────────────
    void fill_stat(const Node *n, struct stat *st)
    {
        std::memset(st, 0, sizeof(*st));
        st->st_uid = g_uid;
        st->st_gid = g_gid;
        st->st_atime = st->st_ctime = g_mtime;
        if (n->is_dir)
        {
            st->st_mtime = g_mtime;
            st->st_mode = S_IFDIR | kDirMode;
            st->st_nlink = 2;
        }
        else
        {
            st->st_mtime = n->mtime ? n->mtime : g_mtime;
            const mode_t sealed = n->mode ? (n->mode & ~0222u) : kFileMode;
            st->st_mode = S_IFREG | (n->writing ? kNewFileMode : sealed);
            st->st_nlink = 1;
            st->st_size = static_cast<off_t>(n->size);
            st->st_blocks = static_cast<blkcnt_t>((n->size + 511) / 512);
        }
    }

    // ── hidden /.tapir control directory (virtual; served by the adapter) ────────
    constexpr const char *kTapirDir     = "/.tapir";
    constexpr const char *kManifestPath = "/.tapir/manifest.json";

    bool under_tapir(const char *path)
    {
        return std::strcmp(path, kTapirDir) == 0 ||
               std::strncmp(path, "/.tapir/", 8) == 0;
    }

    void fill_virtual_dir(struct stat *st)
    {
        std::memset(st, 0, sizeof(*st));
        st->st_uid = g_uid;
        st->st_gid = g_gid;
        st->st_atime = st->st_ctime = st->st_mtime = g_mtime;
        st->st_mode = S_IFDIR | 0555; // r-x: traversable, never writable
        st->st_nlink = 2;
    }

    void fill_virtual_file(struct stat *st, std::size_t size)
    {
        std::memset(st, 0, sizeof(*st));
        st->st_uid = g_uid;
        st->st_gid = g_gid;
        st->st_atime = st->st_ctime = st->st_mtime = g_mtime;
        st->st_mode = S_IFREG | 0444; // read-only
        st->st_nlink = 1;
        st->st_size = static_cast<off_t>(size);
        st->st_blocks = static_cast<blkcnt_t>((size + 511) / 512);
    }

    // ── FUSE ops (delegate to TapeVolume + FUSE glue) ───────────────────────────

    void *t_init(struct fuse_conn_info *, struct fuse_config *cfg)
    {
        cfg->kernel_cache = 1;
        cfg->entry_timeout = 1;
        cfg->attr_timeout = 1;
        cfg->negative_timeout = 0;
        // The WriterThread must start here, after fuse_main() has daemonised (fork +
        // setsid): a jthread started before the fork has no live counterpart in the
        // daemon and its queue would never drain.
        g_vol->start_writer();
        return nullptr;
    }

    void t_destroy(void *)
    {
        if (g_vol)
            g_vol->close(); // final manifest flush + writer join
    }

    int t_getattr(const char *path, struct stat *st, struct fuse_file_info *)
    {
        if (std::strcmp(path, kTapirDir) == 0) { fill_virtual_dir(st); return 0; }
        if (std::strcmp(path, kManifestPath) == 0)
        {
            fill_virtual_file(st, g_vol->manifest_json().size());
            return 0;
        }
        return g_vol->locked([&](Index &idx) -> int {
            const Node *n = idx.resolve(path);
            if (!n) return -ENOENT;
            fill_stat(n, st);
            return 0;
        });
    }

    int t_readdir(const char *path, void *buf, fuse_fill_dir_t filler,
                  off_t, struct fuse_file_info *, enum fuse_readdir_flags)
    {
        if (std::strcmp(path, kTapirDir) == 0) // hidden control dir: list the manifest
        {
            filler(buf, ".", nullptr, 0, static_cast<fuse_fill_dir_flags>(0));
            filler(buf, "..", nullptr, 0, static_cast<fuse_fill_dir_flags>(0));
            struct stat st;
            fill_virtual_file(&st, g_vol->manifest_json().size());
            filler(buf, "manifest.json", &st, 0, FUSE_FILL_DIR_PLUS);
            return 0;
        }
        return g_vol->locked([&](Index &idx) -> int {
            const Node *n = idx.resolve(path);
            if (!n) return -ENOENT;
            if (!n->is_dir) return -ENOTDIR;
            filler(buf, ".", nullptr, 0, static_cast<fuse_fill_dir_flags>(0));
            filler(buf, "..", nullptr, 0, static_cast<fuse_fill_dir_flags>(0));
            for (const auto &[name, child] : n->children)
            {
                struct stat st;
                fill_stat(child.get(), &st);
                filler(buf, name.c_str(), &st, 0, FUSE_FILL_DIR_PLUS);
            }
            return 0;
        });
    }

    int t_open(const char *path, struct fuse_file_info *fi)
    {
        if (std::strcmp(path, kManifestPath) == 0)
        {
            if ((fi->flags & O_ACCMODE) != O_RDONLY)
                return -EPERM; // read-only virtual file
            fi->fh = 0;
            return 0;
        }
        if (std::strcmp(path, kTapirDir) == 0)
            return -EISDIR;
        return g_vol->locked([&](Index &idx) -> int {
            const Node *n = idx.resolve(path);
            if (!n) return -ENOENT;
            if (n->is_dir) return -EISDIR;
            if ((fi->flags & O_ACCMODE) != O_RDONLY)
                return -EPERM; // sealed: read-or-delete only
            fi->fh = 0;
            return 0;
        });
    }

    int t_create(const char *path, mode_t mode, struct fuse_file_info *fi)
    {
        if (under_tapir(path))
            return -EPERM; // the .tapir control dir is read-only
        uint64_t h = 0;
        const int rc = g_vol->create(path, mode, h);
        if (rc == 0)
            fi->fh = h;
        return rc;
    }

    int t_write(const char *, const char *buf, size_t size, off_t off, struct fuse_file_info *fi)
    {
        return g_vol->write(fi->fh, buf, size, off);
    }

    int t_read(const char *path, char *buf, size_t size, off_t offset, struct fuse_file_info *)
    {
        if (std::strcmp(path, kManifestPath) == 0) // serve the loaded manifest verbatim
        {
            const std::string &m = g_vol->manifest_json();
            if (offset < 0 || static_cast<std::size_t>(offset) >= m.size())
                return 0;
            const std::size_t n = std::min(size, m.size() - static_cast<std::size_t>(offset));
            std::memcpy(buf, m.data() + offset, n);
            return static_cast<int>(n);
        }
        return g_vol->read(path, buf, size, offset);
    }

    int t_release(const char *, struct fuse_file_info *fi)
    {
        return g_vol->release(fi->fh);
    }

    int t_truncate(const char *path, off_t size, struct fuse_file_info *)
    {
        if (under_tapir(path))
            return -EPERM;
        return g_vol->locked([&](Index &idx) -> int {
            Node *n = idx.resolve(path);
            if (!n) return -ENOENT;
            if (n->is_dir) return -EISDIR;
            if (n->writing && size == 0 && n->writing->pos == 0) return 0;
            if (n->writing && static_cast<uint64_t>(size) == n->writing->pos) return 0;
            return -EPERM;
        });
    }

    int t_rename(const char *from, const char *to, unsigned int flags)
    {
        if (flags) return -EINVAL; // RENAME_EXCHANGE and friends not supported
        if (under_tapir(from) || under_tapir(to))
            return -EPERM;
        return g_vol->rename(from, to);
    }

    int t_unlink(const char *path)
    {
        if (under_tapir(path))
            return -EPERM;
        return g_vol->unlink(path);
    }

    int t_mkdir(const char *path, mode_t)
    {
        if (under_tapir(path))
            return -EPERM;
        return g_vol->locked([&](Index &idx) -> int {
            if (idx.resolve(path)) return -EEXIST;
            return idx.make_dir(path) ? 0 : -ENOENT;
        });
    }

    int t_rmdir(const char *path)
    {
        if (under_tapir(path))
            return -EPERM;
        return g_vol->locked([&](Index &idx) -> int {
            const Node *n = idx.resolve(path);
            if (!n) return -ENOENT;
            if (!n->is_dir) return -ENOTDIR;
            if (!n->children.empty()) return -ENOTEMPTY;
            return idx.remove_dir(path) ? 0 : -ENOTEMPTY;
        });
    }

    // chmod on staged/writing files updates the stored mode (carried into the tar
    // header). Sealed on-tape files are immutable — reject with EPERM.
    int t_chmod(const char *path, mode_t mode, struct fuse_file_info *)
    {
        if (under_tapir(path))
            return -EPERM;
        return g_vol->locked([&](Index &idx) -> int {
            Node *n = idx.resolve(path);
            if (!n) return -ENOENT;
            if (n->is_dir) return -EPERM;
            if (!n->staged && !n->writing) return -EPERM;
            n->mode = mode;
            return 0;
        });
    }

    // mv(1)/touch(1) call utimensat(). Staged/writing nodes apply the new mtime to
    // Node + Staged; sealed on-tape files are immutable.
    int t_utimens(const char *path, const struct timespec tv[2], struct fuse_file_info *)
    {
        if (under_tapir(path))
            return -EPERM;
        return g_vol->locked([&](Index &idx) -> int {
            Node *n = idx.resolve(path);
            if (!n) return -ENOENT;
            if (!n->is_dir && !n->staged && !n->writing) return -EPERM;
            if (tv)
            {
                const time_t t = (tv[1].tv_nsec == UTIME_NOW)  ? std::time(nullptr)
                               : (tv[1].tv_nsec == UTIME_OMIT) ? n->mtime
                               : tv[1].tv_sec;
                n->mtime = t;
                if (n->staged)
                    n->staged->mtime = t;
            }
            return 0;
        });
    }

    int t_fsync(const char *, int, struct fuse_file_info *)
    {
        g_vol->sync();
        return 0;
    }

    // df/statvfs: used bytes + file count from the index; total/free from the drive's
    // capacity log page (via the -sg node). If capacity is unavailable, degrade to
    // used-as-total with zero free rather than failing the call.
    int t_statfs(const char *, struct statvfs *st)
    {
        constexpr uint64_t unit = 1u << 20; // 1 MiB blocks (the capacity page's unit)
        st->f_bsize = unit;
        st->f_frsize = unit;
        st->f_namemax = 255;

        uint64_t total = 0, freeb = 0;
        const bool have_cap = g_vol->capacity(total, freeb); // no session lock

        uint64_t used = 0, files = 0;
        g_vol->locked([&](Index &idx) {
            for (const auto &f : idx.flat()) { used += f.size; ++files; }
            return 0;
        });
        st->f_files = files;
        st->f_ffree = 0; // append-only: no free-inode notion
        if (have_cap)
        {
            st->f_blocks = total / unit;
            st->f_bfree = st->f_bavail = freeb / unit;
        }
        else
        {
            st->f_blocks = (used + unit - 1) / unit; // round up to whole blocks
            st->f_bfree = st->f_bavail = 0;
        }
        return 0;
    }

    const struct fuse_operations tapir_ops = {
        .getattr  = t_getattr,
        .mkdir    = t_mkdir,
        .unlink   = t_unlink,
        .rmdir    = t_rmdir,
        .rename   = t_rename,
        .chmod    = t_chmod,
        .truncate = t_truncate,
        .open     = t_open,
        .read     = t_read,
        .write    = t_write,
        .statfs   = t_statfs,
        .release  = t_release,
        .fsync    = t_fsync,
        .readdir  = t_readdir,
        .fsyncdir = t_fsync,
        .init     = t_init,
        .destroy  = t_destroy,
        .create   = t_create,
        .utimens  = t_utimens,
    };

} // namespace

int main(int argc, char **argv)
{
    std::setlocale(LC_ALL, "");

    std::string device;
    int bf = 512;
    std::vector<char *> fargs;
    fargs.push_back(argv[0]);
    for (int i = 1; i < argc; ++i)
    {
        const std::string a = argv[i];
        if ((a == "-b" || a == "--block-factor") && i + 1 < argc)
        {
            bf = std::atoi(argv[++i]);
            continue;
        }
        if (device.empty() && !a.empty() && a[0] != '-')
        {
            device = a;
            continue;
        }
        fargs.push_back(argv[i]);
    }
    if (device.empty() || fargs.size() < 2)
    {
        std::fprintf(stderr,
                     "tapir " PACKAGE_VERSION " -- read/append/delete FUSE mount of a tar tape archive\n"
                     "usage: %s <tape-device> <mountpoint> [-b N] [fuse options]\n",
                     argv[0]);
        return 2;
    }
    if (device.rfind("/dev/", 0) != 0)
    {
        std::fprintf(stderr, "tapir: expected a tape device (...-nst), got %s\n", device.c_str());
        return 2;
    }

    static TapeVolume vol(device, bf);
    g_uid   = geteuid();
    g_gid   = getegid();
    g_mtime = time(nullptr);

    std::fprintf(stderr, "tapir: searching for manifest at end of tape %s...\n", device.c_str());
    std::string load_err;
    switch (vol.load(load_err))
    {
    case TapeVolume::LoadResult::Ok:
        break;
    case TapeVolume::LoadResult::LegacyManifest:
        std::fprintf(stderr,
                     "tapir: ERROR: tape %s has an old-format manifest (manifest.json without\n"
                     "       the tapir PAX magic header). Run 'tfsck --upgrade-manifest %s'\n"
                     "       to rewrite it with the required magic, then retry.\n",
                     device.c_str(), device.c_str());
        return 1;
    case TapeVolume::LoadResult::NoManifest:
        std::fprintf(stderr, "tapir: could not read a manifest from %s\n", device.c_str());
        return 1;
    case TapeVolume::LoadResult::ParseError:
        std::fprintf(stderr, "tapir: %s\n", load_err.c_str());
        return 1;
    }

    g_vol = &vol; // WriterThread is created in t_init after fuse_main() daemonises

    std::string vuuid;
    unsigned long long gen = 0;
    std::size_t nfiles = 0;
    int slow_reads = 0; // files lacking a full (block + within-block offset) location
    vol.locked([&](Index &idx) {
        vuuid = idx.volume_uuid();
        gen   = idx.latest_generation();
        const auto flat = idx.flat();
        nfiles = flat.size();
        for (const auto &f : flat)
            if (f.block_number < 0 || f.block_offset < 0)
                ++slow_reads;
        return 0;
    });

    std::fprintf(stderr, "tapir: mounted %s -- volume %s, generation %llu, %zu file(s)\n",
                 device.c_str(), vuuid.c_str(), gen, nfiles);

    // Prime the drive-capacity cache while the drive is idle (pre-fork): a df that
    // lands mid-write is then served this value instead of the degraded used-as-total
    // fallback. The cache is plain data, so it survives fuse_main's daemonize fork
    // (unlike the WriterThread, which must start after it — see t_init).
    uint64_t cap_total = 0, cap_free = 0;
    if (vol.capacity(cap_total, cap_free))
        std::fprintf(stderr, "tapir: capacity %llu MiB total, %llu MiB free\n",
                     static_cast<unsigned long long>(cap_total >> 20),
                     static_cast<unsigned long long>(cap_free >> 20));

    if (slow_reads > 0)
        std::fprintf(stderr,
                     "tapir: NOTE: %d file(s) lack a within-block offset — reads of them use a\n"
                     "       slower full-file scan (results are correct, just not seeked). Run:\n"
                     "           tfsck %s -m %d\n"
                     "       to record exact offsets and enable fast per-member reads.\n",
                     slow_reads, device.c_str(), bf);
    return fuse_main(static_cast<int>(fargs.size()), fargs.data(), &tapir_ops, nullptr);
}
