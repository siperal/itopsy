// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { i18nBuilder } from "keycloakify/login";
import type { ThemeName } from "../kc.gen";

/**
 * The theme's texts. Keep them as plain literals inside this call: the build
 * also reads them from the source to write the message files of the Keycloak
 * server, and it cannot follow imports or variables. If it fails, it only
 * prints a warning, and server messages fall back to Keycloak's own texts.
 *
 * English: Keycloak's own texts, except for the ones below.
 *
 * Turkish: the terms of the Itopsy UI (ui/lib/i18n/tr.ts): "parola",
 * "oturum aç", formal address, buttons as bare verbs, and no suffix attached to
 * a {0} variable. They replace Keycloak's Turkish, which misses many texts and
 * mixes "şifre" and "parola".
 */
const { useI18n, ofTypeI18n } = i18nBuilder
  .withThemeName<ThemeName>()
  .withCustomTranslations({
    // @ts-expect-error The types want the same keys in every language, but
    // missing ones correctly fall back to Keycloak's English.
    en: {
      brandHeadline: "See your network like an attacker.",
      brandText: "Hosts, identities, cloud and software in one graph.",
      brandBy: "by Siperal",

      loginAccountTitle: "Sign in to Itopsy",
      doLogIn: "Sign in",
      doLogout: "Sign out",
      logoutConfirmTitle: "Signing out",
      logoutConfirmHeader: "Do you want to sign out?",
      successLogout: "You are signed out",
      updatePasswordTitle: "Choose a new password",
      passwordNew: "New password",
      emailForgotTitle: "Forgot your password?",
      doForgotPassword: "Forgot your password?",
      backToLogin: "&laquo; Back to sign-in",
      pageExpiredMsg1: "To start signing in again",
      pageExpiredMsg2: "To continue signing in",
      oauth2DeviceVerificationTitle: "Sign in on a device",
      restartLoginTooltip: "Use another account",
    },
    tr: {
      brandHeadline: "Ağınızı bir saldırgan gibi görün.",
      brandText: "Sunucular, kimlikler, bulut ve yazılım tek grafikte.",
      brandBy: "bir Siperal ürünüdür",

      // Signing in
      loginTitle: "Oturum aç · {0}",
      loginAccountTitle: "Itopsy'de oturum açın",
      doLogIn: "Oturum aç",
      username: "Kullanıcı adı",
      usernameOrEmail: "Kullanıcı adı veya e-posta",
      email: "E-posta",
      password: "Parola",
      rememberMe: "Beni hatırla",
      showPassword: "Parolayı göster",
      hidePassword: "Parolayı gizle",
      doForgotPassword: "Parolanızı mı unuttunuz?",
      noAccount: "Hesabınız yok mu?",
      restartLoginTooltip: "Başka bir hesap kullan",
      reauthenticate: "Devam etmek için yeniden oturum açın",
      authenticateStrong: "Devam etmek için güçlü kimlik doğrulama gerekiyor",
      loginTimeout: "Oturum açma süresi doldu. Baştan başlamanız gerekiyor.",
      "identity-provider-login-label": "Veya şununla oturum açın",
      loginChooseAuthenticator: "Oturum açma yöntemini seçin",
      alreadyLoggedIn: "Zaten oturum açtınız.",
      differentUserAuthenticated:
        "Bu oturumda farklı bir kullanıcıyla ({0}) oturum açılmış. Önce oturumu kapatın.",

      // Buttons
      doBack: "Geri",
      doCancel: "İptal",
      doSubmit: "Gönder",
      doContinue: "Devam et",
      doAccept: "Kabul et",
      doDecline: "Reddet",
      doIgnore: "Yok say",
      doClickHere: "Buraya tıklayın",
      doTryAgain: "Yeniden dene",
      doTryAnotherWay: "Başka bir yöntem dene",
      doConfirmDelete: "Silmeyi onayla",
      doLogout: "Oturumu kapat",
      backToLogin: "&laquo; Oturum açma sayfasına dön",
      backToApplication: "&laquo; Uygulamaya dön",
      proceedWithAction: "&raquo; Devam etmek için buraya tıklayın",
      requiredFields: "Zorunlu alanlar",
      languages: "Diller",

      // Passwords
      updatePasswordTitle: "Yeni parola belirleyin",
      passwordNew: "Yeni parola",
      passwordConfirm: "Parola (yeniden)",
      passwordNewConfirm: "Yeni parola (yeniden)",
      logoutOtherSessions: "Diğer cihazlardaki oturumları kapat",
      emailForgotTitle: "Parolanızı mı unuttunuz?",
      emailInstruction:
        "Kullanıcı adınızı veya e-posta adresinizi girin. Yeni parola belirlemeniz için size yönergeleri gönderelim.",
      emailInstructionUsername:
        "Kullanıcı adınızı girin. Yeni parola belirlemeniz için size yönergeleri gönderelim.",
      updatePasswordMessage:
        "Hesabınızı etkinleştirmek için parolanızı değiştirmeniz gerekiyor.",
      resetPasswordMessage: "Parolanızı değiştirmeniz gerekiyor.",
      accountPasswordUpdatedMessage: "Parolanız güncellendi.",
      missingPasswordMessage: "Parolayı girin.",
      notMatchPasswordMessage: "Parolalar eşleşmiyor.",
      invalidPasswordConfirmMessage: "Parolalar eşleşmiyor.",
      invalidPasswordExistingMessage: "Mevcut parola yanlış.",
      invalidPasswordMessage: "Parola yanlış.",
      invalidPasswordBlacklistedMessage:
        "Geçersiz parola: yasaklı parolalar listesinde.",
      invalidPasswordMinLengthMessage:
        "Geçersiz parola: en az {0} karakter olmalı.",
      invalidPasswordMaxLengthMessage:
        "Geçersiz parola: en fazla {0} karakter olabilir.",
      invalidPasswordMinDigitsMessage:
        "Geçersiz parola: en az {0} rakam içermeli.",
      invalidPasswordMinLowerCaseCharsMessage:
        "Geçersiz parola: en az {0} küçük harf içermeli.",
      invalidPasswordMinUpperCaseCharsMessage:
        "Geçersiz parola: en az {0} büyük harf içermeli.",
      invalidPasswordMinSpecialCharsMessage:
        "Geçersiz parola: en az {0} özel karakter içermeli.",
      invalidPasswordNotUsernameMessage:
        "Geçersiz parola: kullanıcı adıyla aynı olamaz.",
      invalidPasswordNotContainsUsernameMessage:
        "Geçersiz parola: kullanıcı adını içeremez.",
      invalidPasswordNotEmailMessage:
        "Geçersiz parola: e-posta adresiyle aynı olamaz.",
      invalidPasswordRegexPatternMessage:
        "Geçersiz parola: istenen biçime uymuyor.",
      invalidPasswordHistoryMessage:
        "Geçersiz parola: son {0} parolanızdan farklı olmalı.",
      invalidPasswordGenericMessage:
        "Geçersiz parola: parola kurallarına uymuyor.",

      // Authenticator app
      loginTotpTitle: "Kimlik doğrulama uygulamasını kurun",
      configureTotpMessage:
        "Hesabınızı etkinleştirmek için kimlik doğrulama uygulamasını kurmanız gerekiyor.",
      loginTotpIntro:
        "Bu hesaba erişmek için tek kullanımlık kod üreten bir uygulama kurmanız gerekiyor",
      loginTotpStep1: "Telefonunuza şu uygulamalardan birini kurun:",
      loginTotpStep2: "Uygulamayı açıp karekodu okutun:",
      loginTotpStep3:
        "Uygulamanın verdiği tek kullanımlık kodu girin ve kurulumu bitirmek için Gönder düğmesine tıklayın.",
      loginTotpStep3DeviceName:
        "Cihazlarınızı ayırt edebilmek için bir cihaz adı yazın.",
      loginTotpManualStep2: "Uygulamayı açıp şu anahtarı girin:",
      loginTotpManualStep3: "Uygulama izin veriyorsa şu ayarları kullanın:",
      loginTotpUnableToScan: "Karekodu okutamıyor musunuz?",
      loginTotpScanBarcode: "Karekod okutmak ister misiniz?",
      loginTotpDeviceName: "Cihaz adı",
      loginTotpType: "Tür",
      loginTotpAlgorithm: "Algoritma",
      loginTotpDigits: "Basamak sayısı",
      loginTotpInterval: "Süre (saniye)",
      loginTotpCounter: "Sayaç",
      "loginTotp.totp": "Zamana dayalı",
      "loginTotp.hotp": "Sayaca dayalı",
      loginOtpOneTime: "Tek kullanımlık kod",
      authenticatorCode: "Tek kullanımlık kod",
      loginCredential: "Kimlik bilgisi",
      missingTotpMessage: "Tek kullanımlık kodu girin.",
      missingTotpDeviceNameMessage: "Cihaz adını girin.",
      invalidTotpMessage: "Kod yanlış veya süresi dolmuş.",
      "error-reset-otp-missing-id": "Bir kimlik doğrulama uygulaması seçin.",
      "otp-display-name": "Kimlik doğrulama uygulaması",
      "otp-help-text": "Uygulamanın gösterdiği doğrulama kodunu girin.",
      "otp-reset-description": "Hangi uygulamanın kaydı kaldırılsın?",

      // Other sign-in methods
      "password-display-name": "Parola",
      "password-help-text": "Parolanızla oturum açın.",
      "auth-username-form-display-name": "Kullanıcı adı",
      "auth-username-form-help-text": "Önce kullanıcı adınızı girin",
      "auth-username-password-form-display-name": "Kullanıcı adı ve parola",
      "auth-username-password-form-help-text":
        "Kullanıcı adınız ve parolanızla oturum açın.",
      "auth-x509-client-username-form-display-name": "X.509 sertifikası",
      "auth-x509-client-username-form-help-text":
        "X.509 istemci sertifikanızla oturum açın.",
      doX509Login: "Şu kullanıcıyla oturum açacaksınız:",
      clientCertificate: "X.509 istemci sertifikası:",
      noCertificate: "[Sertifika yok]",
      kerberosNotConfigured: "Kerberos yapılandırılmamış",
      kerberosNotConfiguredTitle: "Kerberos yapılandırılmamış",
      bypassKerberosDetail:
        "Kerberos ile oturum açmadınız veya tarayıcınız Kerberos için ayarlanmamış. Başka bir yöntemle oturum açmak için devam edin",
      kerberosNotSetUp: "Kerberos kurulu değil. Oturum açamazsınız.",

      // Recovery codes
      "auth-recovery-authn-code-form-display-name": "Kurtarma kodu",
      "auth-recovery-authn-code-form-help-text":
        "Daha önce oluşturduğunuz listeden bir kurtarma kodu girin.",
      "auth-recovery-code-info-message": "İstenen kurtarma kodunu girin.",
      "auth-recovery-code-prompt": "Kurtarma kodu #{0}",
      "auth-recovery-code-header": "Kurtarma koduyla oturum açın",
      "recovery-codes-error-invalid": "Kurtarma kodu yanlış",
      "recovery-code-config-header": "Kurtarma kodları",
      "recovery-code-config-warning-title":
        "Bu sayfadan ayrıldıktan sonra kodları bir daha göremezsiniz",
      "recovery-code-config-warning-message":
        "Kodları yazdırın, indirin veya bir parola yöneticisine kopyalayın ve güvenli bir yerde saklayın. Kurulumu iptal ederseniz bu kodlar hesabınızdan silinir.",
      "recovery-codes-print": "Yazdır",
      "recovery-codes-download": "İndir",
      "recovery-codes-copy": "Kopyala",
      "recovery-codes-copied": "Kopyalandı",
      "recovery-codes-confirmation-message":
        "Bu kodları güvenli bir yere kaydettim",
      "recovery-codes-action-complete": "Kurulumu tamamla",
      "recovery-codes-action-cancel": "Kurulumu iptal et",
      "recovery-codes-download-file-header":
        "Bu kurtarma kodlarını güvenli bir yerde saklayın.",
      "recovery-codes-download-file-description":
        "Kurtarma kodları tek kullanımlıktır. Kimlik doğrulama uygulamanıza erişemediğinizde hesabınıza bu kodlarla girebilirsiniz.",
      "recovery-codes-download-file-date": "Kodların oluşturulma tarihi:",
      "recovery-codes-label-default": "Kurtarma kodları",
      configureBackupCodesMessage:
        "Hesabınızı etkinleştirmek için kurtarma kodları oluşturmanız gerekiyor.",

      // Passkeys
      "webauthn-display-name": "Geçiş anahtarı",
      "webauthn-help-text": "Geçiş anahtarınızla oturum açın.",
      "webauthn-passwordless-display-name": "Geçiş anahtarı",
      "webauthn-passwordless-help-text":
        "Geçiş anahtarınızla parolasız oturum açın.",
      "webauthn-login-title": "Geçiş anahtarıyla oturum açın",
      "webauthn-registration-title": "Geçiş anahtarı kaydedin",
      "webauthn-available-authenticators": "Kullanılabilir geçiş anahtarları",
      "webauthn-unsupported-browser-text":
        "Bu tarayıcı WebAuthn desteklemiyor. Başka bir tarayıcı deneyin veya yöneticinize başvurun.",
      "webauthn-doAuthenticate": "Geçiş anahtarıyla oturum aç",
      "webauthn-createdAt-label": "Oluşturulma",
      "webauthn-registration-init-label": "Geçiş anahtarı",
      "webauthn-registration-init-label-prompt":
        "Geçiş anahtarınıza bir ad verin",
      "webauthn-error-title": "Geçiş anahtarı hatası",
      "webauthn-error-registration": "Geçiş anahtarı kaydedilemedi.<br/> {0}",
      "webauthn-error-api-get": "Geçiş anahtarıyla oturum açılamadı.<br/> {0}",
      "webauthn-error-different-user":
        "Geçiş anahtarı, oturum açan kullanıcıya ait değil.",
      "webauthn-error-auth-verification":
        "Geçiş anahtarı doğrulaması geçersiz.<br/> {0}",
      "webauthn-error-register-verification":
        "Geçiş anahtarı kaydı geçersiz.<br/> {0}",
      "webauthn-error-user-not-found":
        "Geçiş anahtarının kullanıcısı tanınmıyor.",
      "passkey-login-title": "Geçiş anahtarıyla oturum açın",
      "passkey-available-authenticators": "Kullanılabilir geçiş anahtarları",
      "passkey-unsupported-browser-text":
        "Bu tarayıcı geçiş anahtarlarını desteklemiyor. Başka bir tarayıcı deneyin veya yöneticinize başvurun.",
      "passkey-doAuthenticate": "Geçiş anahtarıyla oturum aç",
      "passkey-createdAt-label": "Oluşturulma",
      "passkey-autofill-select": "Geçiş anahtarınızı seçin",

      // Profile and registration
      doRegister: "Kayıt ol",
      doRegisterSecurityKey: "Kaydet",
      registerTitle: "Kayıt ol",
      loginProfileTitle: "Hesap bilgilerini güncelleyin",
      loginIdpReviewProfileTitle: "Hesap bilgilerini güncelleyin",
      updateProfileMessage:
        "Hesabınızı etkinleştirmek için profilinizi güncellemeniz gerekiyor.",
      accountUpdatedMessage: "Hesabınız güncellendi.",
      firstName: "Ad",
      lastName: "Soyad",
      fullName: "Ad soyad",
      website: "Web sitesi",
      phoneNumber: "Telefon numarası",
      phoneNumberVerified: "Telefon numarası doğrulandı",
      emailVerified: "E-posta doğrulandı",
      gender: "Cinsiyet",
      birthday: "Doğum tarihi",
      zoneinfo: "Saat dilimi",
      termsTitle: "Kullanım koşulları",
      acceptTerms: "Kullanım koşullarını kabul ediyorum",
      termsAcceptanceRequired: "Kullanım koşullarını kabul etmeniz gerekiyor.",
      missingFirstNameMessage: "Adı girin.",
      missingLastNameMessage: "Soyadı girin.",
      missingEmailMessage: "E-posta adresini girin.",
      missingUsernameMessage: "Kullanıcı adını girin.",
      usernameExistsMessage: "Bu kullanıcı adı zaten kullanılıyor.",
      emailExistsMessage: "Bu e-posta adresi zaten kullanılıyor.",

      // Email
      emailVerifyTitle: "E-postanızı doğrulayın",
      emailVerifyInstruction1:
        "Doğrulama yönergelerini içeren bir e-posta gönderdik. Gönderilen adres: {0}",
      emailVerifyInstruction2: "E-posta gelmedi mi?",
      emailVerifyInstruction3: "ve yeniden gönderelim.",
      verifyEmailMessage:
        "Hesabınızı etkinleştirmek için e-posta adresinizi doğrulamanız gerekiyor.",
      emailVerifiedMessage: "E-posta adresiniz doğrulandı.",
      emailVerifiedAlreadyMessage: "E-posta adresiniz zaten doğrulanmış.",
      staleEmailVerificationLink:
        "Tıkladığınız bağlantı artık geçerli değil. E-postanızı zaten doğrulamış olabilirsiniz.",
      emailSentMessage:
        "Yönergeleri içeren bir e-posta birazdan size ulaşacak.",
      emailSendErrorMessage:
        "E-posta gönderilemedi, daha sonra yeniden deneyin.",
      updateEmailTitle: "E-postayı güncelle",
      updateEmailMessage:
        "Hesabınızı etkinleştirmek için e-posta adresinizi güncellemeniz gerekiyor.",
      emailUpdateConfirmationSentTitle: "Onay e-postası gönderildi",
      emailUpdateConfirmationSent:
        "Onay e-postası gönderildi. Güncellemeyi tamamlamak için e-postadaki yönergeleri izleyin. Gönderilen adres: {0}",
      emailUpdatedTitle: "E-posta güncellendi",
      emailUpdated: "Hesabınızın yeni e-posta adresi: {0}",

      // Accounts from other identity providers
      confirmLinkIdpTitle: "Bu hesap zaten var",
      confirmLinkIdpReviewProfile: "Profili gözden geçir",
      confirmLinkIdpContinue: "Mevcut hesaba ekle",
      confirmOverrideIdpTitle: "Hesap bağlantısı zaten var",
      confirmOverrideIdpContinue: "Evet, bağlantıyı bu hesapla değiştir",
      federatedIdentityExistsMessage:
        "Bu bilgiye sahip bir kullanıcı zaten var ({0}: {1}). Hesabı bağlamak için hesap yönetiminde oturum açın.",
      federatedIdentityConfirmLinkMessage:
        "Bu bilgiye sahip bir kullanıcı zaten var ({0}: {1}). Nasıl devam etmek istersiniz?",
      federatedIdentityConfirmOverrideMessage:
        "{0} hesabınızı yeni bir hesaba bağlamak istiyorsunuz ({1}: {2}). Hesabınız şu anda başka bir hesaba bağlı ({3}: {4}). Mevcut bağlantı yenisiyle değiştirilsin mi?",
      federatedIdentityConfirmReauthenticateMessage:
        "Hesabınızı bağlamak için kimliğinizi doğrulayın: {0}",
      federatedIdentityUnavailableMessage:
        "Kimlik sağlayıcıyla doğrulanan kullanıcı burada bulunamadı ({1}: {0}). Yöneticinize başvurun.",
      federatedIdentityUnmatchedEssentialClaimMessage:
        "Kimlik sağlayıcının verdiği ID token beklenen bilgiyi içermiyor. Yöneticinize başvurun.",
      nestedFirstBrokerFlowMessage:
        "Bu kimlik sağlayıcı hesabı bilinen bir kullanıcıya bağlı değil ({0}: {1}).",
      linkIdpMessage:
        "Hesabınızı bağlamak için e-posta adresinizi doğrulamanız gerekiyor: {0}",
      linkIdpActionTitle: "Hesap bağlama: {0}",
      linkIdpActionMessage: "Hesabınız bağlansın mı? Kimlik sağlayıcı: {0}",
      emailLinkIdpTitle: "Hesap bağlama: {0}",
      emailLinkIdp1:
        "Hesapları bağlama yönergelerini içeren bir e-posta gönderdik ({0} hesabı {1}, {2} hesabınız).",
      emailLinkIdp2: "E-posta gelmedi mi?",
      emailLinkIdp3: "ve yeniden gönderelim.",
      emailLinkIdp4: "E-postayı başka bir tarayıcıda doğruladıysanız",
      emailLinkIdp5: "ve devam edin.",
      "identity-provider-redirector": "Başka bir kimlik sağlayıcıyla bağlan",
      "idp-email-verification-display-name": "E-posta doğrulaması",
      "idp-email-verification-help-text":
        "Hesabınızı e-postanızı doğrulayarak bağlayın.",
      "idp-username-password-form-display-name": "Kullanıcı adı ve parola",
      "idp-username-password-form-help-text":
        "Hesabınızı oturum açarak bağlayın.",
      identityProviderLinkSuccess:
        "E-postanız doğrulandı. İlk tarayıcınıza dönüp oturum açmaya devam edin.",
      identityProviderLogoutFailure:
        "SAML kimlik sağlayıcıda oturum kapatılamadı",
      identityProviderMissingStateMessage:
        "Kimlik sağlayıcının yanıtında state parametresi eksik.",
      identityProviderMissingCodeOrErrorMessage:
        "Kimlik sağlayıcının yanıtında code veya error parametresi eksik.",
      identityProviderInvalidResponseMessage:
        "Kimlik sağlayıcının yanıtı geçersiz.",
      identityProviderInvalidSignatureMessage:
        "Kimlik sağlayıcının yanıtındaki imza geçersiz.",

      // Access requests from applications and devices
      oauthGrantTitle: "Erişim izni: {0}",
      oauthGrantRequest: "Bu erişim izinlerini veriyor musunuz?",
      oauthGrantInformation:
        "İzin vermeden önce bu uygulamanın verilerinizi nasıl kullandığını öğrenin: {0}",
      oauthGrantReview: "İnceleyebileceğiniz belgeler: ",
      oauthGrantTos: "hizmet koşulları.",
      oauthGrantPolicy: "gizlilik politikası.",
      profileScopeConsentText: "Kullanıcı profili",
      emailScopeConsentText: "E-posta adresi",
      phoneScopeConsentText: "Telefon numarası",
      offlineAccessScopeConsentText: "Çevrimdışı erişim",
      rolesScopeConsentText: "Kullanıcı rolleri",
      organizationScopeConsentText: "Kuruluş",
      oauth2DeviceVerificationTitle: "Cihazda oturum aç",
      verifyOAuth2DeviceUserCode:
        "Cihazınızın gösterdiği kodu girip Gönder düğmesine tıklayın",
      oauth2DeviceInvalidUserCodeMessage: "Kod yanlış, yeniden deneyin.",
      oauth2DeviceExpiredUserCodeMessage:
        "Kodun süresi doldu. Cihazınıza dönüp yeniden bağlanmayı deneyin.",
      oauth2DeviceVerificationCompleteHeader: "Cihazda oturum açıldı",
      oauth2DeviceVerificationCompleteMessage:
        "Bu tarayıcı penceresini kapatıp cihazınıza dönebilirsiniz.",
      oauth2DeviceVerificationFailedHeader: "Cihazda oturum açılamadı",
      oauth2DeviceVerificationFailedMessage:
        "Bu tarayıcı penceresini kapatın, cihazınıza dönün ve yeniden bağlanmayı deneyin.",
      oauth2DeviceConsentDeniedMessage: "Cihazın bağlanmasına izin verilmedi.",
      oauth2DeviceAuthorizationGrantDisabledMessage:
        "Bu istemci OAuth 2.0 cihaz yetkilendirmesini başlatamaz. Akış bu istemci için kapalı.",
      delegationCompleteHeader: "Oturum açıldı",
      delegationCompleteMessage:
        "Bu tarayıcı penceresini kapatıp konsol uygulamanıza dönebilirsiniz.",
      delegationFailedHeader: "Oturum açılamadı",
      delegationFailedMessage:
        "Bu tarayıcı penceresini kapatın, konsol uygulamanıza dönün ve yeniden oturum açmayı deneyin.",
      "organization.select": "Devam etmek için bir kuruluş seçin:",

      // Signing out, deleting
      logoutConfirmTitle: "Oturum kapatılıyor",
      logoutConfirmHeader: "Oturumu kapatmak istiyor musunuz?",
      successLogout: "Oturumunuz kapatıldı",
      failedLogout: "Oturum kapatılamadı",
      "frontchannel-logout.title": "Oturum kapatılıyor",
      "frontchannel-logout.message":
        "Şu uygulamalardaki oturumunuz kapatılıyor",
      deleteCredentialTitle: "Silinecek: {0}",
      deleteCredentialMessage: "Silmek istiyor musunuz: {0}?",
      deleteAccountConfirm: "Hesap silme onayı",
      irreversibleAction: "Bu işlem geri alınamaz",
      deletingImplies: "Hesabınızı sildiğinizde:",
      loggingOutImmediately: "Oturumunuz hemen kapatılır",
      errasingData: "Tüm verileriniz silinir",
      accountUnusable: "Uygulamayı bu hesapla bir daha kullanamazsınız",
      finalDeletionConfirmation:
        "Silinen hesap geri getirilemez. Hesabınızı korumak için İptal düğmesine tıklayın.",
      errorDeletingAccount: "Hesap silinirken hata oluştu",
      deletingAccountForbidden:
        "Kendi hesabınızı silme yetkiniz yok, yöneticinize başvurun.",
      userDeletedSuccessfully: "Kullanıcı silindi",

      // Errors
      errorTitle: "Bir sorun oluştu",
      errorTitleHtml: "Bir sorun oluştu",
      invalidUserMessage: "Kullanıcı adı veya parola yanlış.",
      invalidUsernameMessage: "Kullanıcı adı yanlış.",
      invalidUsernameOrEmailMessage: "Kullanıcı adı veya e-posta yanlış.",
      accountDisabledMessage: "Hesap devre dışı, yöneticinize başvurun.",
      accountTemporarilyDisabledMessage:
        "Hesap geçici olarak kilitlendi; yöneticinize başvurun veya daha sonra yeniden deneyin.",
      expiredCodeMessage: "Oturum açma süresi doldu. Yeniden oturum açın.",
      expiredActionMessage: "İşlemin süresi doldu. Oturum açmaya devam edin.",
      expiredActionTokenNoSessionMessage: "İşlemin süresi doldu.",
      expiredActionTokenSessionExistsMessage:
        "İşlemin süresi doldu. Yeniden başlayın.",
      sessionLimitExceeded: "Çok fazla açık oturum var",
      sessionNotActiveMessage: "Oturum etkin değil.",
      pageExpiredTitle: "Sayfanın süresi doldu",
      pageExpiredMsg1: "Oturum açmaya baştan başlamak için",
      pageExpiredMsg2: "Oturum açmaya devam etmek için",
      staleCodeMessage:
        "Bu sayfa artık geçerli değil, uygulamanıza dönüp yeniden oturum açın",
      invalidCodeMessage:
        "Bir hata oluştu, uygulamanız üzerinden yeniden oturum açın.",
      cookieNotFoundMessage:
        "Çerez bulunamadı. Tarayıcınızda çerezlerin açık olduğundan emin olun.",
      "access-denied": "Erişim reddedildi",
      "access-denied-when-idp-auth": "Kimlik sağlayıcı erişimi reddetti: {0}",
      acrNotFulfilled: "Kimlik doğrulama gereksinimleri karşılanmadı",
      insufficientLevelOfAuthentication:
        "İstenen kimlik doğrulama düzeyi karşılanmadı.",
      credentialSetupRequired:
        "Oturum açılamıyor, önce kimlik bilgilerinizin ayarlanması gerekiyor.",
      invalidTokenRequiredActions: "Bağlantıdaki işlemler geçerli değil",
      invalidParameterMessage: "Geçersiz parametre: {0}",
      missingParameterMessage: "Eksik parametreler: {0}",
      invalidRequestMessage: "Geçersiz istek",
      invalidRequesterMessage: "Geçersiz istemci",
      invalidRedirectUriMessage: "Geçersiz yönlendirme adresi",
      clientNotFoundMessage: "İstemci bulunamadı.",
      clientDisabledMessage: "İstemci devre dışı.",
      unknownLoginRequesterMessage: "Oturum açma isteğini gönderen tanınmıyor",
      loginRequesterNotEnabledMessage:
        "Oturum açma isteğini gönderen istemci etkin değil",
      standardFlowDisabledMessage:
        "İstemci bu response_type ile oturum açma başlatamaz. Standard flow bu istemci için kapalı.",
      implicitFlowDisabledMessage:
        "İstemci bu response_type ile oturum açma başlatamaz. Implicit flow bu istemci için kapalı.",
      httpsRequiredMessage: "HTTPS gerekli",
      pageNotFound: "Sayfa bulunamadı",
      internalServerError: "Sunucuda bir hata oluştu",

      // Field validation
      invalidEmailMessage: "Geçersiz e-posta adresi.",
      "error-invalid-value": "Geçersiz değer.",
      "error-invalid-blank": "Bir değer girin.",
      "error-empty": "Bir değer girin.",
      "error-invalid-length": "Uzunluk {1} ile {2} karakter arasında olmalı.",
      "error-invalid-length-too-short": "En az {1} karakter olmalı.",
      "error-invalid-length-too-long": "En fazla {2} karakter olabilir.",
      "error-invalid-email": "Geçersiz e-posta adresi.",
      "error-invalid-number": "Geçersiz sayı.",
      "error-number-out-of-range": "Sayı {1} ile {2} arasında olmalı.",
      "error-number-out-of-range-too-small":
        "Girilebilecek en küçük sayı: {1}.",
      "error-number-out-of-range-too-big": "Girilebilecek en büyük sayı: {2}.",
      "error-pattern-no-match": "Geçersiz değer.",
      "error-invalid-uri": "Geçersiz URL.",
      "error-invalid-uri-scheme": "Geçersiz URL şeması.",
      "error-invalid-uri-fragment": "Geçersiz URL parçası.",
      "error-user-attribute-required": "Bu alanı doldurun.",
      "error-invalid-date": "Geçersiz tarih.",
      "error-user-attribute-read-only": "Bu alan salt okunur.",
      "error-username-invalid-character": "Geçersiz karakter içeriyor.",
      "error-person-name-invalid-character": "Geçersiz karakter içeriyor.",
      "error-invalid-multivalued-size":
        "{0} için en az {1}, en fazla {2} değer girin.",

      // Actions required from the user
      confirmExecutionOfActions: "Şu işlemleri yapın",
      "requiredAction.CONFIGURE_TOTP": "Kimlik doğrulama uygulamasını kur",
      "requiredAction.TERMS_AND_CONDITIONS": "Kullanım koşulları",
      "requiredAction.UPDATE_PASSWORD": "Parolayı güncelle",
      "requiredAction.UPDATE_PROFILE": "Profili güncelle",
      "requiredAction.VERIFY_EMAIL": "E-postayı doğrula",
      "requiredAction.CONFIGURE_RECOVERY_AUTHN_CODES":
        "Kurtarma kodları oluştur",
      "requiredAction.webauthn-register-passwordless":
        "Parolasız geçiş anahtarı kaydet",

      // SAML
      "saml.post-form.title": "Kimlik doğrulamaya yönlendirme",
      "saml.post-form.message": "Yönlendiriliyorsunuz, bekleyin.",
      "saml.post-form.js-disabled":
        "JavaScript kapalı. Açmanızı öneririz. Devam etmek için aşağıdaki düğmeye tıklayın. ",
    },
  })
  .build();

type I18n = typeof ofTypeI18n;

export { useI18n, type I18n };
