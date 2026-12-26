# Eivro 2.0.4

- Начиная с 2.0.4 для Mac выходят только сборки Apple Silicon. Для Intel сохранена [версия 2.0.3](https://github.com/Zer0ps/Eivro/releases/tag/v2.0.3).
- Обновили Xray до 26.12.22. Сохранённые ссылки и подписки не нужно добавлять заново.
- Для VLESS и VMess поддерживаются прежние настройки Mux и новый формат `settings.multiplex`.
- Если в профиле Trojan включён старый Mux, Eivro открывает отдельные соединения с тем же сервером. На главном экране появится пояснение.

## Какой файл скачать

| Устройство | Файл |
| --- | --- |
| Телефон с Android 14+ | `android-arm64-v8a.apk` для большинства современных телефонов. Вариант `universal.apk` включает также x86_64 |
| Windows 10 22H2 и Windows 11 x64 | `setup.exe` для установки со службой TUN. ZIP для переносимого запуска прокси |
| Mac с Apple Silicon и macOS 26+ | PKG или DMG (`arm64`) |
| Linux x86_64 | RPM для Fedora, DEB для Debian и Ubuntu. Переносимый архив для прокси |

Перед обновлением настольной версии отключите VPN и завершите Eivro через трей.
Проверки Android проводились на эмуляторах x86_64. Установщик Windows не подписан сертификатом издателя, а пакеты macOS не проходили нотаризацию Apple.

[Android](https://github.com/Zer0ps/Eivro/blob/v2.0.4/docs/ANDROID.md) · [Windows](https://github.com/Zer0ps/Eivro/blob/v2.0.4/docs/WINDOWS.md) · [macOS](https://github.com/Zer0ps/Eivro/blob/v2.0.4/docs/MACOS.md) · [Linux](https://github.com/Zer0ps/Eivro/blob/v2.0.4/README.md#установка)
