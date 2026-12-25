cd ~/Documents
cat > splork_py.py <<'PYEOF'
#!/usr/bin/env python3
import ctypes, os

libc = ctypes.CDLL("libSystem.dylib", use_errno=True)
libc.syscall.restype = ctypes.c_long

print("=== 1. syscall() cơ bản ===")
ctypes.set_errno(0)
r = libc.syscall(ctypes.c_int(20))  # getpid
print(f"getpid(20): r={r} (os.getpid={os.getpid()})  errno={ctypes.get_errno()}")

print("\n=== 2. statfs để lấy fsid ===")
class Statfs(ctypes.Structure):
    _fields_ = [
        ("f_bsize", ctypes.c_uint32), ("f_iosize", ctypes.c_int32),
        ("f_blocks", ctypes.c_uint64), ("f_bfree", ctypes.c_uint64),
        ("f_bavail", ctypes.c_uint64), ("f_files", ctypes.c_uint64),
        ("f_ffree", ctypes.c_uint64), ("f_fsid", ctypes.c_int32 * 2),
        ("f_owner", ctypes.c_uint32), ("f_type", ctypes.c_int32),
        ("f_flags", ctypes.c_uint32), ("f_fssubtype", ctypes.c_uint32),
        ("f_fstypename", ctypes.c_char * 16),
        ("f_mntonname", ctypes.c_char * 1024),
        ("f_mntfromname", ctypes.c_char * 1024),
        ("f_flags_ext", ctypes.c_uint32), ("f_reserved", ctypes.c_uint32 * 7),
    ]
buf = Statfs()
r = libc.statfs(b"/private/var/mobile", ctypes.byref(buf))
print(f"statfs: r={r}  fsid=0x{buf.f_fsid[0]:x}/0x{buf.f_fsid[1]:x}")
print(f"  f_fstypename={buf.f_fstypename}")

print("\n=== 3. fsgetpath với nhiều số syscall ===")
out = ctypes.create_string_buffer(1024)
for num in (430, 557, 647, 650):
    ctypes.set_errno(0)
    n = libc.syscall(
        ctypes.c_int(num), out, ctypes.c_size_t(1024),
        ctypes.byref(buf.f_fsid), ctypes.c_uint64(2),
    )
    e = ctypes.get_errno()
    print(f"  syscall({num}): n={n}  errno={e} ({os.strerror(e) if e else 'ok'})")

print("\n=== 4. fsgetpath symbol trực tiếp ===")
if hasattr(libc, "fsgetpath"):
    libc.fsgetpath.restype = ctypes.c_long
    ctypes.set_errno(0)
    n = libc.fsgetpath(out, 1024, buf.f_fsid, 2)
    e = ctypes.get_errno()
    print(f"  libc.fsgetpath: n={n}  errno={e}")
else:
    print("  libc.fsgetpath: KHÔNG CÓ")

print("\n=== 5. containermanager symbols ===")
try:
    cm = ctypes.CDLL("/usr/lib/system/libsystem_containermanager.dylib")
    for sym in [
        "container_query_create", "container_query_free",
        "container_query_set_class", "container_query_set_group_identifiers",
        "container_query_operation_set_flags", "container_query_operation_set_part",
        "container_query_get_single_result",
        "container_query_iterate_results_sync",
        "container_object_get_path", "container_copy_sandbox_token",
    ]:
        print(f"  {sym}: {'yes' if hasattr(cm, sym) else 'NO'}")
except OSError as e:
    print(f"  load failed: {e}")
PYEOF
python3 splork_py.py
