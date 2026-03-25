using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Windows.Forms;

namespace AntivirusSimulasyonu
{
    /// <summary>
    /// Antivirüs Simülasyonu V2.0 - Eğitim Amaçlı
    /// Özellikler:
    /// 1. SHA-256 Hash Tabanlı Tespit
    /// 2. Gerçek Zamanlı Koruma (FileSystemWatcher)
    /// 3. Karantina Sistemi
    /// </summary>
    public partial class Form1 : Form
    {
        // UI Kontrolleri
        private Button btnTestVirusOlustur;
        private Button btnSistemiTara;
        private CheckBox checkBoxGercekZamanliKoruma;
        private ListBox listBoxLoglar;
        private Label labelDurum;
        private Label labelVersiyon;

        // Sistem Değişkenleri
        private string hedefKlasorYolu;
        private string karantinaKlasorYolu;
        private List<string> zararliHashListesi; // SHA-256 hash veritabanı
        private FileSystemWatcher? dosyaIzleyici;
        private bool gercekZamanliKorumaAktif = false;

        public Form1()
        {
            InitializeComponent();
            InitializeSistem();
        }

        /// <summary>
        /// UI bileşenlerini oluşturur ve yerleştirir
        /// </summary>
        private void InitializeComponent()
        {
            this.Text = "Antivirüs Simülasyonu V2.0 - Eğitim Amaçlı";
            this.Size = new Size(900, 650);
            this.StartPosition = FormStartPosition.CenterScreen;
            this.FormBorderStyle = FormBorderStyle.FixedSingle;
            this.MaximizeBox = false;

            // Versiyon Label
            labelVersiyon = new Label
            {
                Text = "V2.0 - Hash Tabanlı Tespit | Gerçek Zamanlı Koruma | Karantina Sistemi",
                Location = new Point(20, 5),
                Size = new Size(850, 20),
                Font = new Font("Segoe UI", 8F, FontStyle.Italic),
                ForeColor = Color.Gray
            };
            this.Controls.Add(labelVersiyon);

            // Test Virüsü Oluştur Butonu
            btnTestVirusOlustur = new Button
            {
                Text = "Test Virüsü Oluştur",
                Location = new Point(20, 30),
                Size = new Size(180, 40),
                Font = new Font("Segoe UI", 10F, FontStyle.Bold),
                BackColor = Color.LightCoral,
                ForeColor = Color.White
            };
            btnTestVirusOlustur.Click += BtnTestVirusOlustur_Click;
            this.Controls.Add(btnTestVirusOlustur);

            // Sistemi Tara ve Temizle Butonu
            btnSistemiTara = new Button
            {
                Text = "Sistemi Tara ve Temizle",
                Location = new Point(210, 30),
                Size = new Size(180, 40),
                Font = new Font("Segoe UI", 10F, FontStyle.Bold),
                BackColor = Color.LightGreen,
                ForeColor = Color.White
            };
            btnSistemiTara.Click += BtnSistemiTara_Click;
            this.Controls.Add(btnSistemiTara);

            // Gerçek Zamanlı Koruma CheckBox
            checkBoxGercekZamanliKoruma = new CheckBox
            {
                Text = "Gerçek Zamanlı Koruma (Açık/Kapalı)",
                Location = new Point(400, 38),
                Size = new Size(280, 25),
                Font = new Font("Segoe UI", 9F, FontStyle.Bold),
                ForeColor = Color.DarkRed
            };
            checkBoxGercekZamanliKoruma.CheckedChanged += CheckBoxGercekZamanliKoruma_CheckedChanged;
            this.Controls.Add(checkBoxGercekZamanliKoruma);

            // Durum Label
            labelDurum = new Label
            {
                Text = "Durum: Sistem başlatılıyor...",
                Location = new Point(20, 85),
                Size = new Size(850, 30),
                Font = new Font("Segoe UI", 10F, FontStyle.Regular),
                ForeColor = Color.DarkBlue
            };
            this.Controls.Add(labelDurum);

            // Log ListBox
            listBoxLoglar = new ListBox
            {
                Location = new Point(20, 125),
                Size = new Size(850, 480),
                Font = new Font("Consolas", 9F, FontStyle.Regular),
                HorizontalScrollbar = true
            };
            this.Controls.Add(listBoxLoglar);

            LogEkle("=== Antivirüs Simülasyonu V2.0 Başlatıldı ===");
        }

        /// <summary>
        /// Sistem klasörlerini ve hash veritabanını başlatır
        /// </summary>
        private void InitializeSistem()
        {
            try
            {
                // Hedef klasörü oluştur (Masaüstünde)
                string masaustuYolu = Environment.GetFolderPath(Environment.SpecialFolder.Desktop);
                hedefKlasorYolu = Path.Combine(masaustuYolu, "GuvenliTestAlani");

                if (!Directory.Exists(hedefKlasorYolu))
                {
                    Directory.CreateDirectory(hedefKlasorYolu);
                    LogEkle($"✓ Hedef klasör oluşturuldu: {hedefKlasorYolu}");
                }
                else
                {
                    LogEkle($"✓ Hedef klasör mevcut: {hedefKlasorYolu}");
                }

                // Karantina klasörünü oluştur (Proje klasöründe)
                string projeKlasorYolu = Application.StartupPath;
                karantinaKlasorYolu = Path.Combine(projeKlasorYolu, "Karantina");

                if (!Directory.Exists(karantinaKlasorYolu))
                {
                    Directory.CreateDirectory(karantinaKlasorYolu);
                    LogEkle($"✓ Karantina klasörü oluşturuldu: {karantinaKlasorYolu}");
                }
                else
                {
                    LogEkle($"✓ Karantina klasörü mevcut: {karantinaKlasorYolu}");
                }

                // Hash veritabanını başlat
                InitializeHashVeritabani();

                labelDurum.Text = $"Durum: Sistem hazır | Hedef: {hedefKlasorYolu}";
            }
            catch (Exception ex)
            {
                MessageBox.Show($"Sistem başlatılırken hata oluştu: {ex.Message}",
                    "Kritik Hata", MessageBoxButtons.OK, MessageBoxIcon.Error);
                LogEkle($"❌ KRİTİK HATA: {ex.Message}");
            }
        }

        /// <summary>
        /// SHA-256 hash veritabanını başlatır
        /// "ZARARLI_DOSYA_IMZASI" içeren örnek dosyanın hash'ini hesaplayıp listeye ekler
        /// </summary>
        private void InitializeHashVeritabani()
        {
            zararliHashListesi = new List<string>();

            try
            {
                // Örnek zararlı dosya içeriği
                string zararliIcerik = "ZARARLI_DOSYA_IMZASI";
                
                // Bu içeriğin SHA-256 hash'ini hesapla
                string hash = HesaplaSHA256Hash(zararliIcerik);
                zararliHashListesi.Add(hash);

                LogEkle($"✓ Hash veritabanı yüklendi: {zararliHashListesi.Count} imza");
                LogEkle($"  Örnek hash: {hash.Substring(0, 16)}...");
            }
            catch (Exception ex)
            {
                LogEkle($"⚠ Hash veritabanı oluşturulurken hata: {ex.Message}");
            }
        }

        /// <summary>
        /// Bir string'in SHA-256 hash değerini hesaplar
        /// </summary>
        private string HesaplaSHA256Hash(string icerik)
        {
            using (SHA256 sha256 = SHA256.Create())
            {
                byte[] hashBytes = sha256.ComputeHash(Encoding.UTF8.GetBytes(icerik));
                return BitConverter.ToString(hashBytes).Replace("-", "").ToLowerInvariant();
            }
        }

        /// <summary>
        /// Bir dosyanın SHA-256 hash değerini hesaplar
        /// </summary>
        private string HesaplaDosyaHash(string dosyaYolu)
        {
            try
            {
                using (SHA256 sha256 = SHA256.Create())
                using (FileStream fileStream = File.OpenRead(dosyaYolu))
                {
                    byte[] hashBytes = sha256.ComputeHash(fileStream);
                    return BitConverter.ToString(hashBytes).Replace("-", "").ToLowerInvariant();
                }
            }
            catch (Exception ex)
            {
                LogEkle($"⚠ Hash hesaplanamadı ({Path.GetFileName(dosyaYolu)}): {ex.Message}");
                return string.Empty;
            }
        }

        /// <summary>
        /// Test virüsü oluşturur (zararlı imza içeren dosya)
        /// </summary>
        private void BtnTestVirusOlustur_Click(object? sender, EventArgs e)
        {
            try
            {
                if (string.IsNullOrEmpty(hedefKlasorYolu) || !Directory.Exists(hedefKlasorYolu))
                {
                    MessageBox.Show("Hedef klasör bulunamadı!", "Hata",
                        MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }

                // Rastgele dosya adı oluştur
                string rastgeleAd = $"test_dosyasi_{Guid.NewGuid().ToString("N").Substring(0, 8)}.txt";
                string dosyaYolu = Path.Combine(hedefKlasorYolu, rastgeleAd);

                // Zararlı dosya imzası
                string zararliIcerik = "ZARARLI_DOSYA_IMZASI";

                // Dosyayı oluştur
                File.WriteAllText(dosyaYolu, zararliIcerik);

                // Hash'ini hesapla ve göster
                string hash = HesaplaDosyaHash(dosyaYolu);
                LogEkle($"✓ Test virüsü oluşturuldu: {rastgeleAd}");
                LogEkle($"  Hash: {hash.Substring(0, 32)}...");
                labelDurum.Text = $"Durum: Test virüsü oluşturuldu - {rastgeleAd}";
            }
            catch (Exception ex)
            {
                MessageBox.Show($"Test virüsü oluşturulurken hata oluştu: {ex.Message}",
                    "Hata", MessageBoxButtons.OK, MessageBoxIcon.Error);
                LogEkle($"❌ HATA: {ex.Message}");
            }
        }

        /// <summary>
        /// Manuel tarama işlemi - Tüm dosyaları hash kontrolü ile tarar
        /// </summary>
        private void BtnSistemiTara_Click(object? sender, EventArgs e)
        {
            try
            {
                if (string.IsNullOrEmpty(hedefKlasorYolu) || !Directory.Exists(hedefKlasorYolu))
                {
                    MessageBox.Show("Hedef klasör bulunamadı!", "Hata",
                        MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }

                LogEkle("=== Manuel Tarama Başlatıldı ===");
                labelDurum.Text = "Durum: Tarama yapılıyor...";

                int bulunanVirüsSayisi = 0;
                int karantinayaAlinanSayisi = 0;

                // Klasördeki tüm dosyaları al
                string[] dosyalar = Directory.GetFiles(hedefKlasorYolu, "*.*", SearchOption.TopDirectoryOnly);

                LogEkle($"📁 Toplam {dosyalar.Length} dosya taranıyor...");

                foreach (string dosyaYolu in dosyalar)
                {
                    try
                    {
                        string dosyaAdi = Path.GetFileName(dosyaYolu);
                        LogEkle($"🔍 Taranıyor: {dosyaAdi}");

                        // Dosyanın hash'ini hesapla
                        string dosyaHash = HesaplaDosyaHash(dosyaYolu);

                        if (string.IsNullOrEmpty(dosyaHash))
                        {
                            LogEkle($"⚠ Hash hesaplanamadı: {dosyaAdi}");
                            continue;
                        }

                        // Hash veritabanında kontrol et
                        if (zararliHashListesi.Contains(dosyaHash))
                        {
                            bulunanVirüsSayisi++;
                            LogEkle($"⚠ VİRÜS BULUNDU (Hash Eşleşmesi): {dosyaAdi}");
                            LogEkle($"  Hash: {dosyaHash.Substring(0, 32)}...");

                            // Karantinaya al
                            if (KarantinayaAl(dosyaYolu, dosyaAdi))
                            {
                                karantinayaAlinanSayisi++;
                                LogEkle($"✓ Karantinaya alındı: {dosyaAdi}");
                            }
                        }
                        else
                        {
                            LogEkle($"✓ Güvenli: {dosyaAdi}");
                        }
                    }
                    catch (Exception dosyaHatasi)
                    {
                        LogEkle($"⚠ Dosya işlenemedi: {Path.GetFileName(dosyaYolu)} - {dosyaHatasi.Message}");
                    }
                }

                // Tarama sonuçları
                LogEkle("=== Tarama Tamamlandı ===");
                LogEkle($"📊 Toplam taranan: {dosyalar.Length} dosya");
                LogEkle($"⚠ Bulunan virüs: {bulunanVirüsSayisi} adet");
                LogEkle($"🔒 Karantinaya alınan: {karantinayaAlinanSayisi} dosya");

                if (bulunanVirüsSayisi > 0)
                {
                    labelDurum.Text = $"Durum: {bulunanVirüsSayisi} virüs bulundu ve karantinaya alındı!";
                    MessageBox.Show($"{bulunanVirüsSayisi} adet zararlı dosya bulundu ve karantinaya alındı!",
                        "Tarama Sonucu", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                }
                else
                {
                    labelDurum.Text = "Durum: Sistem temiz - Virüs bulunamadı";
                    MessageBox.Show("Sistem temiz! Zararlı dosya bulunamadı.",
                        "Tarama Sonucu", MessageBoxButtons.OK, MessageBoxIcon.Information);
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show($"Tarama sırasında hata oluştu: {ex.Message}",
                    "Hata", MessageBoxButtons.OK, MessageBoxIcon.Error);
                LogEkle($"❌ HATA: {ex.Message}");
                labelDurum.Text = "Durum: Hata oluştu";
            }
        }

        /// <summary>
        /// Zararlı dosyayı karantina klasörüne taşır ve .infected uzantısı ekler
        /// </summary>
        private bool KarantinayaAl(string dosyaYolu, string dosyaAdi)
        {
            try
            {
                if (string.IsNullOrEmpty(karantinaKlasorYolu) || !Directory.Exists(karantinaKlasorYolu))
                {
                    LogEkle($"⚠ Karantina klasörü bulunamadı!");
                    return false;
                }

                // Zaman damgası ekleyerek benzersiz isim oluştur
                string zamanDamgasi = DateTime.Now.ToString("yyyyMMdd_HHmmss");
                string uzanti = Path.GetExtension(dosyaAdi);
                string dosyaAdiUzantisiz = Path.GetFileNameWithoutExtension(dosyaAdi);
                string karantinaDosyaAdi = $"{dosyaAdiUzantisiz}_{zamanDamgasi}{uzanti}.infected";
                string karantinaDosyaYolu = Path.Combine(karantinaKlasorYolu, karantinaDosyaAdi);

                // Dosyayı karantinaya taşı
                File.Move(dosyaYolu, karantinaDosyaYolu);

                return true;
            }
            catch (Exception ex)
            {
                LogEkle($"❌ Karantinaya alma hatası: {ex.Message}");
                return false;
            }
        }

        /// <summary>
        /// Gerçek zamanlı koruma açık/kapalı kontrolü
        /// </summary>
        private void CheckBoxGercekZamanliKoruma_CheckedChanged(object? sender, EventArgs e)
        {
            if (checkBoxGercekZamanliKoruma.Checked)
            {
                GercekZamanliKorumayiBaslat();
            }
            else
            {
                GercekZamanliKorumayiDurdur();
            }
        }

        /// <summary>
        /// FileSystemWatcher ile gerçek zamanlı korumayı başlatır
        /// </summary>
        private void GercekZamanliKorumayiBaslat()
        {
            try
            {
                if (string.IsNullOrEmpty(hedefKlasorYolu) || !Directory.Exists(hedefKlasorYolu))
                {
                    MessageBox.Show("Hedef klasör bulunamadı!", "Hata",
                        MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    checkBoxGercekZamanliKoruma.Checked = false;
                    return;
                }

                // FileSystemWatcher oluştur
                dosyaIzleyici = new FileSystemWatcher(hedefKlasorYolu)
                {
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.CreationTime,
                    Filter = "*.*",
                    EnableRaisingEvents = true
                };

                // Event handler'ları ekle
                dosyaIzleyici.Created += DosyaIzleyici_Olusturuldu;
                dosyaIzleyici.Changed += DosyaIzleyici_Degistirildi;

                gercekZamanliKorumaAktif = true;
                LogEkle("🛡️ Gerçek Zamanlı Koruma AKTİF");
                labelDurum.Text = "Durum: Gerçek Zamanlı Koruma Aktif - Dosyalar otomatik taranıyor";
            }
            catch (Exception ex)
            {
                MessageBox.Show($"Gerçek zamanlı koruma başlatılamadı: {ex.Message}",
                    "Hata", MessageBoxButtons.OK, MessageBoxIcon.Error);
                LogEkle($"❌ Gerçek Zamanlı Koruma Hatası: {ex.Message}");
                checkBoxGercekZamanliKoruma.Checked = false;
            }
        }

        /// <summary>
        /// Gerçek zamanlı korumayı durdurur
        /// </summary>
        private void GercekZamanliKorumayiDurdur()
        {
            try
            {
                if (dosyaIzleyici != null)
                {
                    dosyaIzleyici.EnableRaisingEvents = false;
                    dosyaIzleyici.Dispose();
                    dosyaIzleyici = null;
                }

                gercekZamanliKorumaAktif = false;
                LogEkle("⏸️ Gerçek Zamanlı Koruma DURDURULDU");
                labelDurum.Text = "Durum: Gerçek Zamanlı Koruma Kapalı";
            }
            catch (Exception ex)
            {
                LogEkle($"⚠ Gerçek Zamanlı Koruma durdurulurken hata: {ex.Message}");
            }
        }

        /// <summary>
        /// Yeni dosya oluşturulduğunda otomatik tarama yapar
        /// </summary>
        private void DosyaIzleyici_Olusturuldu(object sender, FileSystemEventArgs e)
        {
            // UI thread'inde çalışması için Invoke kullan
            if (this.InvokeRequired)
            {
                this.Invoke(new Action(() => DosyayiTara(e.FullPath, e.Name)));
            }
            else
            {
                DosyayiTara(e.FullPath, e.Name);
            }
        }

        /// <summary>
        /// Dosya değiştirildiğinde otomatik tarama yapar
        /// </summary>
        private void DosyaIzleyici_Degistirildi(object sender, FileSystemEventArgs e)
        {
            // UI thread'inde çalışması için Invoke kullan
            if (this.InvokeRequired)
            {
                this.Invoke(new Action(() => DosyayiTara(e.FullPath, e.Name)));
            }
            else
            {
                DosyayiTara(e.FullPath, e.Name);
            }
        }

        /// <summary>
        /// Tek bir dosyayı hash kontrolü ile tarar (Gerçek Zamanlı Koruma için)
        /// </summary>
        private void DosyayiTara(string dosyaYolu, string dosyaAdi)
        {
            try
            {
                // Dosyanın işlem sırasında kilitli olma durumunu kontrol et
                if (!File.Exists(dosyaYolu))
                {
                    return;
                }

                // Kısa bir bekleme süresi (dosya yazma işleminin tamamlanması için)
                System.Threading.Thread.Sleep(500);

                LogEkle($"🔍 [Gerçek Zamanlı] Taranıyor: {dosyaAdi}");

                // Dosyanın hash'ini hesapla
                string dosyaHash = HesaplaDosyaHash(dosyaYolu);

                if (string.IsNullOrEmpty(dosyaHash))
                {
                    LogEkle($"⚠ [Gerçek Zamanlı] Hash hesaplanamadı: {dosyaAdi}");
                    return;
                }

                // Hash veritabanında kontrol et
                if (zararliHashListesi.Contains(dosyaHash))
                {
                    LogEkle($"⚠ [Gerçek Zamanlı] VİRÜS BULUNDU: {dosyaAdi}");
                    LogEkle($"  Hash: {dosyaHash.Substring(0, 32)}...");

                    // Karantinaya al
                    if (KarantinayaAl(dosyaYolu, dosyaAdi))
                    {
                        LogEkle($"✓ [Gerçek Zamanlı] Karantinaya alındı: {dosyaAdi}");
                        labelDurum.Text = $"Durum: Virüs tespit edildi ve karantinaya alındı - {dosyaAdi}";
                        
                        // Kullanıcıyı bilgilendir
                        MessageBox.Show($"Zararlı dosya tespit edildi ve karantinaya alındı!\n\nDosya: {dosyaAdi}",
                            "Gerçek Zamanlı Koruma", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    }
                }
                else
                {
                    LogEkle($"✓ [Gerçek Zamanlı] Güvenli: {dosyaAdi}");
                }
            }
            catch (Exception ex)
            {
                LogEkle($"⚠ [Gerçek Zamanlı] Tarama hatası ({dosyaAdi}): {ex.Message}");
            }
        }

        /// <summary>
        /// Log mesajını ListBox'a ekler
        /// </summary>
        private void LogEkle(string mesaj)
        {
            if (listBoxLoglar != null)
            {
                string zamanDamgasi = DateTime.Now.ToString("HH:mm:ss.fff");
                string logMesaji = $"[{zamanDamgasi}] {mesaj}";
                
                if (this.InvokeRequired)
                {
                    this.Invoke(new Action(() =>
                    {
                        listBoxLoglar.Items.Add(logMesaji);
                        listBoxLoglar.SelectedIndex = listBoxLoglar.Items.Count - 1;
                    }));
                }
                else
                {
                    listBoxLoglar.Items.Add(logMesaji);
                    listBoxLoglar.SelectedIndex = listBoxLoglar.Items.Count - 1;
                }
            }
        }

        /// <summary>
        /// Form kapatılırken FileSystemWatcher'ı temizle
        /// </summary>
        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            GercekZamanliKorumayiDurdur();
            base.OnFormClosing(e);
        }
    }
}

