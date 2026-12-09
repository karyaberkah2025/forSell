# Panduan Pembuktian Polinomial Lean di forSell

Dokumen ini menjelaskan kemampuan Lean yang benar-benar ada di repositori, termasuk batasnya. Tujuannya agar peneliti dapat membaca hasil bukti tanpa mengira bahwa seluruh hipotesis riset otomatis menjadi teorema.

## 1. Berapa banyak data Lean yang dikomit?

Inventaris branch `main` pada 9 Desember 2026 menunjukkan:

- Satu berkas sumber Lean: `ForSellProofs.lean`.
- Tiga deklarasi theorem di dalamnya:
  - `distributivity_over_rationals`
  - `difference_of_squares`
  - `rearrangement_identity`
- Ukuran berkas sekitar 352 byte. Tidak ada kumpulan dataset teorema Lean yang besar di repositori.

Versi toolchain dikunci dalam `lean-toolchain` ke Lean 4.36.0. `lakefile.toml` mengunci dependensi Mathlib ke commit `fc4f59e577feb1a4956671bc04ac18aaaf8cd842`. Mathlib diunduh oleh Lean/Lake saat lingkungan formal disiapkan; seluruh kode Mathlib tidak disalin ke repositori forSell.

## 2. Bentuk kode theorem yang ada

Contoh dari `ForSellProofs.lean`:

```lean
theorem difference_of_squares (a b : ℚ) :
    (a + b) * (a - b) = a^2 - b^2 := by
  ring
```

Cara membacanya:

- `theorem difference_of_squares`: nama pernyataan yang akan dibuktikan.
- `(a b : ℚ)`: variabel `a` dan `b` adalah bilangan rasional.
- Bagian setelah `:`: proposisi matematis yang hendak dibuktikan.
- `:= by`: mulai menuliskan bukti menggunakan tactic Lean.
- `ring`: tactic Mathlib yang menormalisasi ekspresi pada struktur ring dan menyelesaikan identitas polinomial tersebut.

Peneliti matematika dapat memahami contoh ini dengan aljabar dasar dan pengenalan singkat terhadap sintaks Lean. Kodenya cukup dekat dengan notasi matematika. Namun AST/JSON yang menjadi masukan mesin tetap merupakan format teknis, bukan bahasa Indonesia atau bahasa alami.

## 3. Bagaimana forSell menghasilkan bukti?

Untuk jalur Polynomial CEGIS, alur aktualnya adalah:

1. Peneliti memberikan contoh input-output, data validasi, dan spesifikasi simbolik polinomial.
2. Mesin sintesis mencari program kandidat yang cocok dengan contoh terbatas tersebut.
3. Kandidat dan spesifikasi dikonversi ke AST bertipe yang dibatasi. CEGIS API saat ini menerima variabel, konstanta integer, penjumlahan, pengurangan, perkalian, dan negasi.
4. Sistem membentuk representasi polinomial kanonik dengan koefisien rasional, lalu menghasilkan sertifikat normalisasi yang dapat diperiksa ulang secara independen.
5. `Lean4MathlibBackend` membangkitkan kode Lean yang dibentuk dari AST tervalidasi. Kode ini bukan teks Lean bebas dari pengguna.
6. Dalam bentuk paling sederhana, kode yang dibangkitkan secara konseptual seperti ini:

   ```lean
   import Mathlib

   example (x : ℚ) :
       (x + 1) * (x - 1) = x^2 - 1 := by
     ring
   ```

7. Lean dijalankan sebagai proses host yang dibatasi waktu dan ukuran output. Status `proved` hanya diberikan ketika proses Lean berhasil dan kernel Lean menerima deklarasi tersebut. Kesalahan sintaks, theorem yang salah, toolchain yang tidak tersedia, Mathlib yang tidak tersedia, atau timeout tidak dianggap sebagai bukti.
8. Jika hasil riset dijalankan dalam mode produksi `FORESELL_REQUIRE_TCB_MATH=1`, forSell juga mewajibkan eksekusi normalisasi polinomial oleh worker eksternal aSelf Lane P. Sertifikat host dan TCB harus identik, worker harus memiliki bukti attestation yang valid, eksekusi harus terisolasi, dihentikan dengan terverifikasi, dan cgroup-nya dibersihkan. Host Lean menjadi corroboration; ia bukan pengganti eksekusi TCB.

Sumber implementasi utama: `engine/exact_math.py`, `engine/polynomial_research.py`, `engine/pbe_formal.py`, dan `engine/lane_p.py`.

## 4. Apa yang dibuktikan dan apa yang tidak?

Ketika status theorem diterima, cakupannya adalah kesetaraan dua ekspresi polinomial yang didukung di atas field rasional `ℚ`, dengan satu ekspresi berasal dari kandidat hasil sintesis dan satu lagi dari spesifikasi simbolik yang diberikan peneliti.

Hal itu **tidak** membuktikan:

- bahwa spesifikasi simbolik sesuai dengan fenomena empiris;
- bahwa sampel terbatas membuktikan hukum universal di dunia nyata;
- bahwa data sumber autentik atau bebas bias;
- bahwa model AI benar hanya karena beberapa provider setuju;
- bahwa semua metode ilmiah forSell berjalan di dalam aSelf TCB.

Bedakan tiga jenis bukti yang ditampilkan sistem:

| Jenis | Makna |
|---|---|
| Lean kernel proof | Kernel Lean menerima bukti formal untuk proposition yang dikirimkan |
| Exact polynomial certificate | Algoritme normalisasi menghitung bentuk kanonik yang sama dan verifier menghitung ulang sertifikat |
| aSelf Lane P attestation | Bukti eksekusi worker matematika yang diwajibkan dalam mode produksi; ini membuktikan kondisi eksekusi, bukan kebenaran empiris spesifikasi |

## 5. Batas implementasi yang perlu diketahui peneliti

- Lean dipanggil sebagai child process pada host, dengan timeout maksimal 30 detik dan batas capture output. Metadata implementasi menyatakan `kernel_enforced_sandbox=false`, `filesystem_isolation=false`, `network_isolation=false`, dan `cgroup_limits_enforced=false` untuk proses Lean itu sendiri. Jadi jangan menyebut proses Lean sebagai worker yang dijalankan di dalam TCB.
- Mode produksi mewajibkan aSelf TCB untuk exact-normalization worker Lane P. Bila TCB atau attestation tidak tersedia, forSell seharusnya menahan status theorem dan mengembalikan status kegagalan yang sesuai.
- forSell belum menyediakan penerjemah bahasa alami umum dari kalimat peneliti ke theorem Lean. Peneliti harus memberikan spesifikasi simbolik terstruktur yang didukung.
- Sistem ini bukan Lean theorem library untuk semua disiplin ilmu. Grammar polinomial saat ini tidak mencakup seluruh analisis real, kalkulus, persamaan diferensial, statistik, kausalitas, atau pembuktian empiris.

**Kesimpulan untuk peneliti:** tiga theorem yang dikomit mudah dibaca oleh orang dengan dasar aljabar. Bukti dinamis yang dibuat oleh forSell juga dirancang agar pendek dan mudah dibaca untuk identitas polinomial. Yang masih belum tersedia adalah antarmuka bahasa alami dan cakupan theorem formal yang luas.
