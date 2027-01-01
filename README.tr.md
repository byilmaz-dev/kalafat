# Kalafat

[English](README.md)

Harbor'daki imajların zafiyetli **OS paketlerini** yeniden build etmeden günceller.
Kubernetes üzerinde gecelik bir CronJob olarak çalışır (Trivy + Copacetic + BuildKit).

```text
Trivy taraması → düzeltilebilir CRITICAL/HIGH var mı?
  → Copa özgün imajı yamalar → geçici aday tag → tekrar tarama
  → zafiyet azaldıysa <tag>-patched-N → loglanan helm upgrade komutu
```

Kaynak tag değişmez. Deploy otomatik yapılmaz; komutu siz veya CI çalıştırır.

## Hangi imaj nasıl güncellenir?

| İmaj | Yöntem |
|---|---|
| Kendi imajınız, OS paketi zafiyeti | Bu araç |
| Kendi imajınız, uygulama kütüphanesi (npm, pip, Maven, Go) zafiyeti | Bağımlılığı yükseltip yeniden build |
| Public imaj | Helm values'taki sürümü yükseltin |
| Public imaj, düzeltilmiş sürüm henüz yok | Normal bir Harbor projesine kopyalayıp bu araca ekleyin (proxy cache projesine push yapılamaz) |

Yama köprüdür: CI'daki sonraki build eski base imajı kullanırsa zafiyet geri gelir.
CI'da `docker build --pull --no-cache` kullanın ve düzenli yeniden build planlayın.

## Kurulum

Gereksinimler: Kubernetes 1.30+, Helm 3.8+ ve Harbor.

1. Harbor'da hedef projeler için robot hesabı açın. Yetkiler: repository pull/push/list,
   artifact read/list, tag create/delete/list.

2. Namespace ve Secret:

   ```bash
   kubectl create namespace kalafat
   # Rootless BuildKit, Unconfined seccomp ister; baseline/restricted profili buna izin vermez.
   kubectl label namespace kalafat pod-security.kubernetes.io/enforce=privileged
   kubectl -n kalafat create secret docker-registry harbor-kalafat \
     --docker-server=harbor.example.com --docker-username='robot$kalafat' --docker-password='...'
   # Harbor kurum CA'sı kullanıyorsa:
   kubectl -n kalafat create configmap kurum-ca --from-file=ca.crt
   ```

3. İmajlarınızı `values-prod.yaml` dosyasına yazın:

   ```yaml
   harbor:
     host: harbor.example.com
   images:
     - repository: uygulamalar/siparis-api
       tagPattern: '^v?[0-9]+\.[0-9]+\.[0-9]+$'
   # Harbor kurum CA'sı kullanıyorsa:
   # caConfigMap: kurum-ca
   ```

4. Kurun ve hemen deneyin:

   ```bash
   helm upgrade --install kalafat oci://ghcr.io/byilmaz-dev/charts/kalafat -n kalafat -f values-prod.yaml
   kubectl -n kalafat create job --from=cronjob/kalafat deneme
   kubectl -n kalafat logs -f job/deneme -c patcher
   ```

   İlk çalışma `dryRun: true` ile yalnızca rapor verir. Sonuç doğruysa `false` yapın.
   Bütün ayarlar [chart/values.yaml](chart/values.yaml) içinde açıklanmıştır.

## Ağ izinleri

CDN IP'leri değiştiği için izinleri IP yerine **alan adı** ile, tercihen bir egress proxy üzerinden verin.
Proxy kullanıyorsanız `proxy.*` değerlerini doldurun.

| Kaynak | Hedef | Neden |
|---|---|---|
| CronJob pod'u | Harbor, 443 | İmaj ve API |
| CronJob pod'u | Aşağıdaki paket depoları, 80 ve 443 | Yamalar |
| CronJob pod'u veya Harbor proxy cache | `mirror.gcr.io`, `googlecode.l.googleusercontent.com` | Trivy veritabanı (varsayılan) |
| CronJob pod'u veya Harbor proxy cache | `ghcr.io`, `pkg-containers.githubusercontent.com` | Trivy veritabanı yedeği; distroless için Copa araç imajları |
| CronJob pod'u | `endoflife.date` | İsteğe bağlı; erişilemezse yama devam eder |
| Node'lar veya Harbor proxy cache | `ghcr.io`, `pkg-containers.githubusercontent.com`, Docker Hub | Kalafat, BuildKit ve nginx imajları |

Paket depoları base imaja bağlıdır. Yaygın varsayılanlar:

| Base | Adres |
|---|---|
| Debian | İç repo varsa gerekmez (aşağıya bakın). Yoksa `deb.debian.org`, `security.debian.org` |
| Ubuntu | İç repo varsa gerekmez. Yoksa `archive.ubuntu.com`, `security.ubuntu.com` (arm64: `ports.ubuntu.com`) |
| Alpine | `dl-cdn.alpinelinux.org` |
| Red Hat UBI | `cdn-ubi.redhat.com` |

Kesin adresi imajın içinden okuyun: `/etc/apt/sources.list*`, `/etc/apk/repositories`, `/etc/yum.repos.d/`.
Rocky/Alma gibi mirror listesi kullanan dağıtımlar isteği değişen adreslere yönlendirebilir;
base imajda sabit `baseurl` tanımlayın.

Copa depo adresini değiştiremez, imajda ne tanımlıysa onu kullanır. Proxy TLS trafiğini açıyorsa
kurum CA'sı yamalanan imajın içinde de bulunmalıdır, yoksa HTTPS depolar hata verir.

## İç Debian/Ubuntu repoları

Copa, imajın içinde tanımlı repoyu kullanır. İki yol var:

1. **İmajlar zaten iç repoya bakıyorsa** ek ayar gerekmez. Kalıcı ve önerilen çözüm budur:
   iç repo adresini ve gerekiyorsa GPG anahtarını ve kurum CA'sını kendi base imajınıza koyun.
2. **İmajlar `deb.debian.org` / `archive.ubuntu.com` kullanıyorsa** `aptMirrors` tanımlayın.
   Pod içindeki nginx bu istekleri iç reponuza çevirir, imaj değişmez.

   ```yaml
   aptMirrors:
     deb.debian.org/debian: https://mirror.example.com/debian
     deb.debian.org/debian-security: https://mirror.example.com/debian-security
     archive.ubuntu.com/ubuntu: https://mirror.example.com/ubuntu
     security.ubuntu.com/ubuntu: https://mirror.example.com/ubuntu
   ```

   Yalnızca imajdaki `http://` kaynakları çevrilir (resmi Debian/Ubuntu imajlarının varsayılanı).
   `https://` kaynaklar için 1. yolu kullanın.

İç repoda şunları kontrol edin:

- **Güvenlik depoları** dahil mi? (`bookworm-security`, `noble-security` gibi). Yoksa yama bulunamaz ve sonuç `no-update` olur.
- **Senkron sıklığı** en az günlük mü? Yama, iç repodaki paketten daha yeni olamaz.
- **İmza:** Birebir mirror ise resmi GPG imzası korunur. Repo kendi anahtarınızla yeniden imzalanıyorsa
  o anahtar imajın içinde olmalıdır, yoksa `apt-get update` hata verir.

## Bilinmesi gerekenler

- **Values dosyası:** `helm upgrade` sonrasında yeni tag'i Git'teki values dosyasına da yazın.
  Yazmazsanız sonraki deploy eski, zafiyetli tag'e döner.
- **Helm 4:** `--atomic` yerine `--rollback-on-failure` kullanın.
- **Harbor "Prevent vulnerable images from running":** Açıksa zafiyetli kaynak imajın pull'unu da
  engelleyebilir; aracı açmadan önce bir projede deneyin.
- **İmza:** Kaynak imajın imza ve attestation'ları yamalı imaja taşınmaz. Admission'da imza
  doğruluyorsanız yamalı imajı imzalayan bir adım ekleyin.
- **Immutable tag kuralları:** `*-copa-candidate*` tag'lerini kapsamamalıdır, yoksa silinemezler.
- **Temizlik:** Eski `*-patched-*` tag'leri için Harbor'da tag retention kuralı tanımlayın.

## Durum ve katkı

Kalafat yeni bir proje. CI, bütün akışı kind içindeki gerçek bir Harbor ile, özel CA ve apt yönlendirmesiyle dener.
Dış proxy, Harbor proxy cache ve arm64 node desteği var, ama henüz testi yok. Kalafat çok sayıda
üretim ortamında da kullanılmadı. Önce `dryRun`, sonra test ortamıyla başlayın.

Issue ve pull request'leri Türkçe veya İngilizce açabilirsiniz: [CONTRIBUTING.md](CONTRIBUTING.md).
Lisans: [Apache-2.0](LICENSE).
