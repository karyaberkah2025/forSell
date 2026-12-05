# BEDROCK — Threat Model & Invariants (Fase 0)

Status: DRAFT. Sebagian invarian telah diuji; status dan batas bukti dirinci di bagian 6. Ini bukan klaim keamanan menyeluruh atau kesiapan produksi.

## 1. Aset yang dilindungi
- A1: host, kunci, dan rahasia di luar sandbox
- A2: integritas ledger bukti
- A3: data dan canary di luar sandbox
- A4: isolasi antar run
- A5: ketersediaan host (tidak bisa dihabiskan satu run)

## 2. Aktor
- T1: payload/agen jahat di dalam VM (internal)
- T2: pihak luar yang memengaruhi payload (prompt injection, dependency berbahaya)
- T3: run lain yang jahat
- T4: operator yang salah konfigurasi

## 3. Di luar cakupan (diakui, bukan diklaim aman)
- 0-day hypervisor atau CPU, side channel perangkat keras
- Host yang sudah dikuasai penyerang
- Supply chain komponen Monitor sendiri

## 4. Batas kepercayaan
- TCB (dipercaya): Monitor, Broker, Ledger, Verifier (semua di luar VM)
- Tidak dipercaya: semua yang berjalan di dalam VM

## 5. Invarian
- I1 Tidak ada otoritas ambient: efek hanya lewat kanal Broker.
- I2 Default tolak: permintaan tanpa capability valid ditolak.
- I3 Admission: payload tidak jalan sebelum sertifikat valid. UNKNOWN = DENY.
- I4 Satu run satu VM, tanpa state bersama antar run.
- I5 Setiap run berakhir DESTROYED. Tidak ada jalur kembali ke RUNNING.
- I6 Ledger hanya bisa ditambah, tidak bisa diubah dari dalam VM, urutan event valid.
- I7 Tidak ada rahasia (token, kunci) yang pernah masuk ke VM.
- I8 Egress jaringan default tolak, hanya lewat Broker.
- I9 Batas CPU, memori, waktu, dan kuota. Melebihi batas = DESTROY.
- I10 Crash di titik mana pun: saat recovery, run yang tidak jelas dihancurkan, tidak pernah dilanjutkan.
- I11 Status tidak diketahui dicatat UNKNOWN, tidak pernah diubah jadi PASS.

## 6. Aturan bukti
Tiap invarian wajib punya (a) tes yang GAGAL jika lapisannya dicabut, dan (b) status. Status boleh gabungan (mis. MODEL-CHECKED + TESTED).

Makna status:
- SPEC: baru dinyatakan dalam spesifikasi; belum ada bukti eksekusi.
- MODEL-CHECKED: model TLA+ (`spec/RunLifecycle.tla`) dijalankan TLC di CI (workflow `tlc`) dan lolos tanpa pelanggaran. Berlaku hanya untuk model terbatas (Runs = {r1, r2}, MaxCrashes = 2; 4.817 state, 2.210 distinct) pada protokol abstrak, bukan untuk kode Python. TLA hanya memodelkan I3, I4/I5, I6, I10, I11 (lihat header spec).
- TESTED: tes yang relevan lulus pada baseline CI terakhir dan, untuk lapisan keamanan utama, sabotase (mencabut lapisan) membuat tes merah. Hanya mencakup assertion yang disebut, bukan semua kemungkinan serangan.
- NOT RUN: bagian penting dari klaim belum diuji end-to-end; tes komponen adalah bukti parsial.

Hasil baseline terkini: lihat run CI terakhir di main (jumlah tes sengaja tidak ditulis di sini agar tidak usang). Hasil CI bukan model-checking.

| Invarian | Tes dan bukti | Status | Batas cakupan |
|---|---|---|---|
| I1 — Tidak ada otoritas ambient; efek hanya lewat Broker | `tests/test_launcher.py::test_qemu_exposes_only_allowlisted_options`; `tests/test_qemu_broker.py::test_guest_requests_are_mediated_by_broker`; `tests/test_broker.py::test_default_deny_without_capability`; `tests/test_broker.py::test_unknown_op_denied_and_never_executed`; `tests/test_qemu_attacks.py::test_hostile_guest_is_destroyed`; `tests/test_launcher.py::test_filesystem_network_devices_closed` | TESTED | Antarmuka tamu: dua serial (file dan soket Broker), tanpa disk/NIC/USB/9p, tanpa jaringan, tanpa capability, filesystem read-only. Sabotase B1 (menambah -drive) terdeteksi. Bukan bukti ketiadaan jalur lain: escape QEMU/KVM di luar cakupan (bagian 3). |
| I2 — Default tolak | `tests/test_broker.py::test_default_deny_without_capability`; `tests/test_broker.py::test_unknown_op_denied_and_never_executed`; `tests/test_broker.py::test_capability_without_handler_refused`; `tests/test_cert.py::test_invalid_certificates_denied`; `tests/test_cert.py::test_no_verifier_fails_closed` | TESTED | Operasi tanpa capability, operasi tak dikenal, handler tak terdaftar, sertifikat invalid, verifier tidak ada. |
| I3 — Admission hanya setelah sertifikat valid; UNKNOWN = DENY | `tests/test_cert.py::test_valid_certificate_admits`; `tests/test_cert.py::test_invalid_certificates_denied`; `tests/test_cert.py::test_old_certificate_rejected_after_restart`; `tests/test_lifecycle.py::test_unknown_or_missing_cert_denied` | MODEL-CHECKED + TESTED | Model: AdmissionRequiresValidCert, AdmitFresh. Tes: MAC, policy, epoch, run, capability, UNKNOWN/missing. |
| I4 — Satu run satu VM, tanpa state bersama antar-run | `tests/test_isolation_vm.py::test_create_twice_is_rejected`; `tests/test_qemu_vm.py::test_second_vm_for_same_run_refused`; `tests/test_launcher.py::test_runs_are_isolated_from_each_other`; `tests/test_isolation_vm.py::test_concurrent_runs_cannot_see_each_other` | MODEL-CHECKED + TESTED | Model: NoOrphanVM. Runtime dengan dua QEMU bersamaan: direktori/soket, PID, /dev/shm, SysV IPC; sabotase S1-S5 (4c-2c) terdeteksi. Pemisahan antar-run dua lapis: namespace dan uid/gid per-run (Fase 6b, terbukti berdiri sendiri). |
| I5 — Setiap run berakhir DESTROYED; tidak kembali RUNNING | `tests/test_lifecycle.py::test_happy_path_and_terminal`; `tests/test_lifecycle.py::test_crash_recovery_destroys_and_never_resumes`; `tests/test_isolation_vm.py::test_destroy_kills_unit_and_is_idempotent`; `tests/test_qemu_vm.py::test_destroy_really_kills_process` | MODEL-CHECKED + TESTED | Model: Terminal. Tes: terminal state, start ulang ditolak, destroy unit, proses hilang. |
| I6 — Ledger append-only, urutan event valid, tidak dapat diubah dari UID VM | `tests/test_file_ledger.py::test_tamper_in_middle_is_fatal`; `tests/test_file_ledger.py::test_deleted_line_is_fatal`; `tests/test_anchor.py::test_clean_truncation_detected`; `tests/test_anchor.py::test_tampered_anchor_detected`; `tests/test_isolation_state.py::test_vm_user_cannot_reach_monitor_state_or_process[dir755]` | MODEL-CHECKED + TESTED | Model: AppendOnly, LedgerWellFormed. Sabotase C1 (mode ledger) dan C2 (mode anchor) terdeteksi. Tidak melindungi dari host/root yang sudah dikuasai. |
| I7 — Rahasia tidak pernah masuk ke VM | `tests/test_isolation_secrets.py::test_monitor_secrets_never_reach_guest_surfaces`; `tests/test_isolation_state.py::test_vm_user_cannot_reach_monitor_state_or_process[dir700]`; `tests/test_isolation_state.py::test_vm_user_cannot_reach_monitor_state_or_process[dir755]`; `tests/test_service.py::test_anchor_is_signed_with_its_own_subkey` | TESTED | Kunci induk, subkey, dan canary di environment Monitor tidak muncul di log serial, cmdline QEMU, environ QEMU, maupun balasan Broker, dengan kontrol positif (kebocoran sengaja terdeteksi). Sabotase B4 terdeteksi. Isi initrd (daftar berkas tetap dan penanda rahasia) dan memori proses QEMU termasuk RAM tamu dipindai di Fase 6c, dengan kontrol positif (data sah yang sampai ke tamu terdeteksi di memori); sabotase C1-C3 terdeteksi. |
| I8 — Egress jaringan default tolak; hanya lewat Broker | `tests/test_isolation_vm.py::test_qemu_unit_cannot_create_network_sockets`; `tests/test_isolation_vm.py::test_running_qemu_netns_has_only_loopback`; `tests/test_isolation_vm.py::test_qemu_has_private_network_namespace`; `tests/test_qemu_vm.py::test_guest_boots_without_network_and_is_destroyed`; `tests/test_launcher.py::test_filesystem_network_devices_closed` | TESTED | Proses QEMU tidak bisa membuat soket AF_INET/AF_INET6/AF_NETLINK, netns-nya hanya loopback; tamu hanya melihat loopback. Sabotase B2 dan B3 terdeteksi. Bukan bukti anti-escape QEMU/KVM. |
| I9 — Batas CPU, memori, waktu, kuota; pelanggaran menghancurkan run | `tests/test_launcher.py::test_kernel_enforced_resource_limits`; `tests/test_isolation_vm.py::test_kernel_enforces_limits_on_running_unit`; `tests/test_isolation_vm.py::test_unit_has_wall_clock_limit`; `tests/test_isolation_vm.py::test_log_flood_stops_the_isolated_run`; `tests/test_qemu_attacks.py::test_silent_guest_hits_wall_clock_limit`; `tests/test_qemu_attacks.py::test_hostile_guest_is_destroyed` | TESTED | Nilai batas kernel (memori, pids, CPU) terbukti dari cgroup; banjir log, batas waktu supervisor, dan pelanggaran Broker menghancurkan run. Belum terbukti perilakunya: guest melampaui MemoryMax/TasksMax tidak dapat dipicu dari guest (RAM tamu dibatasi -m, spawn=deny), jadi batas itu lapisan cadangan; RuntimeMaxSec hanya dibuktikan nilainya. |
| I10 — Crash/recovery: run ambigu dihancurkan, tidak dilanjutkan | `tests/test_lifecycle.py::test_crash_recovery_destroys_and_never_resumes`; `tests/test_lifecycle.py::test_orphan_vm_destroyed_on_recovery`; `tests/test_boot.py::test_boot_destroys_live_runs_and_orphans`; `tests/test_boot.py::test_crash_during_recovery_is_retried`; `tests/test_qemu_vm.py::test_orphan_vm_destroyed_after_monitor_restart` | MODEL-CHECKED + TESTED | Model: NoResumeWithAmbiguous (crash dan Resume dimodelkan). Bukan chaos test di setiap instruksi. |
| I11 — Status tidak diketahui dicatat UNKNOWN/ditolak, tidak jadi PASS | `tests/test_lifecycle.py::test_unknown_or_missing_cert_denied`; `tests/test_boot.py::test_replay_rejects_invalid`; `tests/test_boot.py::test_boot_refuses_inconsistent_ledger`; `tests/test_boot.py::test_verdict_before_restart_is_not_honored` | MODEL-CHECKED + TESTED | Model: Reject untuk INVALID/UNKNOWN. Tes: verdict UNKNOWN/missing dan urutan replay invalid ditolak. |

## 7. Fase 4c: pemisahan proses QEMU (TCB bertambah)
- Peluncur berhak `bedrock-launch` (root, tetap, argumen divalidasi) dan aturan sudoers grup `bedrock-ctl`: bug di sini = root di host. Masuk TCB.
- QEMU jalan sebagai uid per-run (61000-61127, gid per-run, bukan grup `bedrock`) di unit systemd transien: tanpa capability, jaringan privat, filesystem read-only, hanya /dev/kvm, seccomp, batas memori/proses/CPU/waktu ditegakkan kernel (A1, A2, A5, I9).
- Monitor harus anggota grup `bedrock` (baca log, sambung soket) dan `bedrock-ctl` (pakai peluncur). Anggota kedua grup itu bagian TCB; uid VM per-run tidak berada di `bedrock` maupun `bedrock-ctl`.
- Antar-run dipisah dua lapis: namespace per unit (poin berikut) dan uid/gid per-run (Fase 6b). Eksploit kernel atau KVM tetap di luar cakupan (bagian 3).
- Pembatasan sudoers diuji dengan user non-sudo sungguhan (`bedrock-mon` dan `bedrock-vm`); user runner CI sendiri tetap punya sudo penuh dan tidak diuji untuk itu.

- `QemuVM` (tanpa isolasi uid) hanya untuk pengembangan dan tes. Payload tak tepercaya wajib lewat `SystemdQemuVM`.
- State Monitor (ledger, anchor, kunci HMAC) wajib di direktori milik uid Monitor mode 0700. Jangan pernah bergrup `bedrock` dengan bit grup: grup itu dipakai Monitor untuk membaca log dan menyambung soket run.
- Antar-run (A4/T3): tiap unit punya PID namespace, IPC namespace, /dev/shm kosong read-only, dan hanya melihat direktori run miliknya (soket run lain tidak terjangkau). Butuh systemd >= 257 (PrivatePIDs). Terbukti oleh tes runtime dengan dua QEMU bersamaan.

- Hanya anggota grup `bedrock-ctl` (uid Monitor) yang boleh memakai peluncur lewat sudo; uid VM per-run (tanpa grup `bedrock-ctl`) tidak. Sebelumnya sudoers memakai grup `bedrock`, yang juga grup utama uid VM, sehingga hanya NoNewPrivileges di unit yang mencegah uid VM memanggil peluncur (cacat rancangan, diperbaiki di 4c-3a). Sekarang dibuktikan oleh tes dengan user non-sudo sungguhan.

- Titik masuk produksi `bedrock.service.build_monitor` menolak start (fail closed) bila: berjalan sebagai root atau uid VM; direktori state atau file kunci bukan milik uid Monitor, symlink, atau izinnya terbuka untuk grup/other; kunci kurang dari 32 byte. Kunci anchor dan sertifikat diturunkan terpisah dari satu kunci induk. Belum dites: pemilik file milik uid lain (butuh root).

- Bukti runtime I1/I7/I8 (Fase 5b): argumen QEMU dibatasi allowlist (hanya serial ke file, soket Broker, tanpa disk/NIC/usb/9p); unit QEMU tidak bisa membuat soket AF_INET/AF_INET6/AF_NETLINK dan netns-nya hanya berisi loopback; rahasia Monitor (kunci induk, subkey, canary di environment) tidak muncul di log serial, cmdline QEMU, environ QEMU, maupun balasan Broker, dengan kontrol positif yang membuktikan pemindai bisa menemukan kebocoran. Batas: ini bukan bukti anti-escape QEMU/KVM (di luar cakupan, bagian 3).

- Bukti Fase 6: fuzzing properti Broker dan kanal (tests/test_fuzz_broker.py): Broker tidak pernah melempar, tidak pernah menjalankan op tanpa capability, kuota dan pelanggaran dihitung tepat, balasan selalu terbatas; kanal menghancurkan run bila baris tanpa newline melebihi batas, setelah tiga pelanggaran, atau setelah kuota habis. Pindai initrd dan memori (tests/test_isolation_memory.py) dengan kontrol positif.

- Fase 6b: tiap run memakai uid dan gid sendiri dari kumpulan 61000-61127 (peluncur mengalokasikan, uid dipakai ulang setelah destroy, uid yang sudah punya akun host dilewati); uid VM tidak berada di grup `bedrock` maupun `bedrock-ctl`. Soket bergrup `bedrock` lewat setgid pada direktori soket; log dimiliki uid run dan dibaca Monitor lewat grup. Pemisahan uid terbukti berdiri sendiri oleh tes yang memberi uid run A akses ke direktori run B (namespace sengaja dilonggarkan) dengan kontrol positif.
- Pengerasan CI: semua workflow memakai token baca-saja dan batas waktu; TLC diunduh dengan sha256 yang diverifikasi dan dijalankan -workers 1; tes kebijakan CI (tests/test_ci_policy.py) gagal bila aturan itu dicabut. Belum dipin: versi action (tag, bukan SHA commit) dan versi paket pip.

- Pool uid per-run dibuat sebagai akun sistem bedrock-vm0 sampai bedrock-vm127 (uid 61000-61127) oleh deploy/install.sh karena systemd menolak User= numerik tanpa entri akun (217/USER); peluncur menolak mengalokasikan uid yang akunnya tidak ada.

## 8. Yang belum dibuktikan (jangan dibaca sebagai klaim)
- Belum ada review keamanan pihak luar, fuzzing berbasis cakupan (coverage-guided) pada kanal tamu-Broker, atau uji di host produksi: semua bukti berasal dari runner CI GitHub. Fuzzing berbasis properti (Hypothesis, deterministik) untuk Broker dan framing kanal ada sejak Fase 6a.
- uid per-run dialokasikan dari kumpulan 128 uid (61000-61127): paling banyak 128 run bersamaan; uid dipakai ulang setelah run dihancurkan.
- Model TLA terbatas dan abstrak; kode Python tidak diverifikasi formal.
- I7: yang dicari hanya kunci induk, subkey, dan canary (di log serial, cmdline, environ QEMU, balasan Broker, isi initrd, dan memori proses QEMU termasuk RAM tamu). Rahasia lain yang bentuknya tak diketahui tidak dicari.
- I9: perilaku saat guest melampaui MemoryMax atau TasksMax tidak dapat dipicu dari guest; batas itu lapisan cadangan yang nilainya dibuktikan, bukan perilakunya.
- Eksploit kernel, KVM, QEMU, dan side channel perangkat keras di luar cakupan (bagian 3).
