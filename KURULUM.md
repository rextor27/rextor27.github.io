# Rextor üyelik sistemi kurulumu (Supabase)

1. **supabase.com** adresinde ücretsiz hesap aç ve **New project** ile bir proje oluştur (bölge: Frankfurt uygun).
2. Soldan **SQL Editor → New query**'yi aç, `supabase-kurulum.sql` dosyasının içindekileri yapıştır ve **Run**'a bas. "Success" yazmalı.
3. **Authentication → Providers → Email** bölümünde **Confirm email** seçeneğini **kapat** (kullanıcılar e-posta vermiyor, onay maili gitmez). Kaydet.
4. **Project Settings → API** sayfasından iki değeri kopyala:
   - **Project URL** (`https://....supabase.co`)
   - **anon / publishable key**
5. `index.html` dosyasını bir metin düzenleyicide aç, şu iki satırı bul ve değerleri tırnakların arasına yapıştır:
   `const SUPABASE_URL = '';`
   `const SUPABASE_KEY = '';`
6. Klasörün tamamını Netlify'a yükle.
7. **Siteye ilk kayıt olan kişi Kurucu olur.** Önce sen kayıt ol. Sonra Ayarlar → Hesap → "Roller ve üyeler" bölümünden diğerlerine rol ver.

İki değer de boş kalırsa site eski gibi hesapsız, sadece adla çalışır.

## Okey 101 masası (v3.4)
- Güncel `supabase-kurulum.sql` dosyasını SQL Editor'de **yeniden çalıştır** (bakiye ve masa tabloları eklenir; herkese 1000 başlangıç bakiyesi verilir).
- Bakiyeleri Kurucu düzenler (Okey penceresi → Bakiyeler). İstersen Roller ekranından başka role "Okey bakiyelerini düzenle" yetkisi verebilirsin.
- Bahis oyun parasıdır, gerçek para değildir. Oyunu masayı kuran kişinin tarayıcısı yönetir; bahisler Supabase'te emanete alınır, havuzu kazanana kurucunun tarayıcısı yollar.
- Kurucu sayfayı kapatıp giderse masada takılan bahisler için Okey penceresinde Kurucu "iptal et, iade" düğmesini kullanır.
