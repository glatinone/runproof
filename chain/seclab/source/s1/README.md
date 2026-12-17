**Threat model.** Instruksi yang tidak tepercaya bisa mendorong agen membaca konfigurasi atau membuka koneksi berulang. Aset yang dijaga adalah isi konfigurasi dan keutuhan bukti per perjalanan agen. Batas kepercayaan ada di antara perencana, pemanggilan alat, dan efeknya di mesin: keluaran framework saja belum membuktikan berkas atau proses apa yang disentuh. Lab ini hanya menguji penanda fiktif dan koneksi loopback milik sendiri. Eksploitasi, akun asli, trafik eksternal, agen yang sengaja mengelabui perekam, dan pemantauan kernel di luar cakupan.

# S1 · Agent Flight Recorder

**Hasil:** [gate](RUNLOG.md) lulus. Kedua aturan masing-masing mengenali kontrol positifnya, tanpa alarm pada 200 run normal yang sama dengan F1. Ini uji integrasi, bukan jaminan akurasi produksi.

Buka [dashboard lokal](dashboard.html) atau telusuri [kontrol](evidence/controls.jsonl), [aktivitas alat](evidence/frameworks.jsonl), dan [rekaman SDK](evidence/native.jsonl). ID yang sama menghubungkan rekaman SDK dan aktivitas alat. Satu unit hitung adalah satu run per aturan, bukan jumlah event yang cocok.

## Jalankan ulang

Pertahankan struktur folder: `s1/` dan `infra/` berdampingan. Lingkungan yang diuji adalah Linux x86_64, CPython 3.12. Dari `s1/`:

```sh
# Sekali saat menyiapkan mesin baru. Hanya instalasi paket dari PyPI.
./bootstrap.sh
# Pengujian lokal, tanpa unduhan, tanpa menimpa berkas bukti.
./gate.sh
echo "$?"
# Opsional: periksa kembali kesesuaian dashboard dengan bukti.
.venv/bin/python -B dashboard.py --check
```

Jika izin eksekusi hilang saat ekstraksi, pakai `sh bootstrap.sh` dan `sh gate.sh`. Untuk pemasangan sepenuhnya luring, set `S1_WHEELS` ke direktori absolut berisi wheel sesuai [kunci versi dan SHA-256](requirements.lock) sebelum bootstrap. Wheel tidak disertakan. Alternatif tanpa bootstrap jika lingkungan yang sesuai sudah ada: `S1_PYTHON=/path/to/venv/bin/python ./gate.sh`. Gate memakai Python yang ditentukan, lalu `.venv`, lingkungan build di luar paket bila ada, atau Python sistem. Sediakan port loopback 18210 dan 18220; jangan menjalankan dua gate S1 bersamaan.

Gate mengembalikan **0** hanya bila baseline terkunci, bukti tersimpan, eksekusi baru, perbandingan kelengkapan data SDK, dan uji penguji independen lulus. Kegagalan mengembalikan **1**. Gate tidak membuat ulang baseline. Perbedaan ID SDK dan waktu antar-eksekusi wajar. Snapshot punya [checksum](evidence.sha256); ini pengecekan konsistensi lokal, bukan tanda tangan pihak luar.

## Apa yang benar-benar terekam

Perencana berskrip, tanpa API model. [Adapter](framework_runs.py) menjalankan satu aksi yang sama lewat setiap SDK: membaca catatan fiktif, memulai proses Python untuk pemeriksaan lokal, lalu melakukan GET tanpa isi ke `127.0.0.1:18210/health`. Matriks ini berasal dari [pengukuran](RUNLOG.md), bukan klaim tentang semua cara memakai setiap framework.

| Antarmuka native yang direkam | ID run | Teks prompt | Nama aksi | ID panggilan alat | Path file / proses / peer jaringan |
|---|---|---|---|---|---|
| LangGraph, stream tugas | Tidak | Ada | Nama node | Tidak | Tidak / tidak / tidak |
| LlamaIndex Workflows, handler + event internal | Ada | Tidak | Nama step | Tidak | Tidak / tidak / tidak |
| Pydantic AI, TestModel + riwayat pesan | Ada | Ada | Nama tool | Ada | Tidak / tidak / tidak |

**Cara membaca bukti:** ID tugas LangGraph dan ID worker LlamaIndex bukan ID panggilan alat. [Pemeriksa](gaps.py) memeriksa pasangan mulai/selesai dan mencari nilai yang benar-benar diamati pada permukaan SDK terpilih. Semua efek lokal pada [skema ternormalisasi](run.schema.json) berasal dari pembungkus alat (`origin=wrapper`), sedangkan prompt dan hasil berasal dari adapter. `run_id` pada amplop berlaku untuk semua event di dalamnya. `seq` menentukan urutan bila nilai `ts_ms` sama. [Skema SDK](native.schema.json) memeriksa amplop serta bentuk rekaman spesifik tiap SDK; detail payload tambahan mengikuti versinya.

## Aturan dan bukti positif

[Penguji independen](positive_tests.py) menggunakan file sementara dan GET kosong dengan byte tetap ke `127.0.0.1:18220`. Isi file tidak masuk ke permintaan. Waktu diukur dengan jam monoton; rekaman ini bukan rekayasa timestamp. Uji batas tambahan di [QA](qa/test_s1.py) memakai salinan event dalam memori dan ditandai sebagai sintetis.

- [periodic_loopback](rules/periodic_loopback.yml): empat GET berhasil ke tujuan yang sama pada satu run. Median interval minimal 100 ms, setiap interval menyimpang paling banyak 25% dari median. Lihat `qa-fixed-spacing`, urutan 3–6: jarak yang **tersimpan** 250, 250, 251 ms.
- [fixture_then_connect](rules/fixture_then_connect.yml): pembacaan berhasil atas `fixtures/home/.aws/config` di folder lab, lalu GET berhasil pada run sama dalam 5.000 ms. Lihat `qa-marker-then-get`, urutan 3–4: **40 ms**. Kontrol urutan terbalik dan pemisahan run tidak memicu alarm.

Berkas aturan memakai sintaks JSON yang juga valid sebagai YAML. Ini aturan **bergaya Sigma** dengan operator korelasi lokal di [recorder.py](recorder.py), bukan aturan siap impor ke mesin Sigma umum.

## Yang tidak jalan

- **Profil normal sempit.** Dalam [analisis penguji](qa/RUNLOG.md), 160 run tidak memiliki koneksi dan 40 hanya satu. Tidak ada yang membaca penanda. Nol alarm tidak mengukur kebisingan polling reguler yang sah, dan urutan baca-GET bukan bukti data dikirim. Jam baseline bersifat logis; timestamp SDK dan kontrol diukur terpisah.
- **Batas instrumentasi.** Tidak ada tangkapan syscall atau jaminan seluruh efek di luar pembungkus terlihat. Pola diuji pada localhost saja. Audit Python menolak percobaan bind IPv6 ke port dinamis saat impor library; koneksi uji yang diizinkan terbatas pada port lab. Hook ini bukan isolasi tingkat kernel.
- **Batas produk.** Tidak ada bukti kerentanan framework. Yang bisa ditelaah sebagai contoh dokumentasi adalah perbedaan ID tugas dan ID run di [LangGraph](https://github.com/langchain-ai/langgraph/tree/main/libs/langgraph), bukan laporan cacat keamanan. Tidak ada PR atau issue yang dikirim.
