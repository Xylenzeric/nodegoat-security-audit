# Security Assessment & Vulnerability Patching Report — OWASP NodeGoat

**Target Aplikasi:** OWASP NodeGoat (`http://localhost:4000`)  
**Metode Pengujian:** Grey-Box Penetration Testing & Source Code Review  
**Environment:** Ubuntu Linux, Docker Engine, Burp Suite Community Edition, Firefox  

---

## Ringkasan Eksekutif

Pengujian keamanan dilakukan terhadap aplikasi web **OWASP NodeGoat** (*RetireEasy Employee Retirement Savings Management*) yang dijalankan secara lokal menggunakan Docker. Dari hasil pengujian, ditemukan **2 kerentanan utama** yang berdampak pada kerahasiaan data pengguna dan keamanan sesi klien, yaitu **Insecure Direct Object Reference (IDOR)** dan **Stored Cross-Site Scripting (XSS)**. Kedua kerentanan tersebut telah berhasil diperbaiki (*patched*) pada kode sumber aplikasi dan diverifikasi ulang.

| No | Kerentanan | Kategori OWASP | Skor CVSS v3.1 | Tingkat Risiko | Status |
| :-- | :--- | :--- | :---: | :---: | :---: |
| 1 | Insecure Direct Object Reference (IDOR) | A01:2021 – Broken Access Control | **6.5 (Medium)** | Medium | **Patched** |
| 2 | Stored Cross-Site Scripting (XSS) | A03:2021 – Injection | **5.4 (Medium)** | Medium | **Patched** |

---

## Temuan #1: Insecure Direct Object Reference (IDOR) pada Endpoint `/allocations/:userId`

### 1. Deskripsi Kerentanan
Endpoint `GET /allocations/:userId` menerima parameter `userId` secara langsung dari URL tanpa memvalidasi apakah `userId` yang diminta benar-benar milik pengguna yang sedang terautentikasi (`req.session.userId`). Akibatnya, pengguna biasa dapat melihat data alokasi aset pensiun milik pengguna lain hanya dengan mengganti angka ID pada URL.

### 2. Penilaian Risiko (CVSS v3.1)
* **Skor CVSS:** `6.5` (**Medium**)
* **Vector String:** `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`
* **Dampak:** Kebocoran informasi finansial sensitif (persentase alokasi saham, obligasi, dan reksa dana) milik pengguna lain (*Horizontal Privilege Escalation*).

### 3. Proof of Concept (PoC)
1. Login sebagai pengguna biasa (`user1`, dengan `userId = 2`).
2. Akses menu **Allocations** (`http://localhost:4000/allocations/2`).
3. Ubah parameter ID pada URL menjadi `3` (`http://localhost:4000/allocations/3`).
4. Server tetap mengembalikan halaman **Asset Allocations for Will Smith** tanpa otorisasi.

![PoC IDOR Before Patch](poc-1-idor.png)

### 4. Remediasi & Patching (`app/routes/allocations.js`)
Menambahkan validasi kepemilikan sesi di backend sebelum melakukan *query* ke database. Jika `req.params.userId` tidak sama dengan `req.session.userId`, server menolak permintaan dengan status **`403 Forbidden`**.

```javascript
this.displayAllocations = (req, res, next) => {
    const { userId } = req.session;
    const { userId: requestedUserId } = req.params;

    if (String(userId) !== String(requestedUserId)) {
        return res.status(403).send("403 Forbidden: Access denied to another user's allocations.");
    }

    const { threshold } = req.query;

    allocationsDAO.getByUserIdAndThreshold(userId, threshold, (err, allocations) => {
        if (err) return next(err);
        return res.render("allocations", {
            userId,
            allocations,
            environmentalScripts
        });
    });
};
