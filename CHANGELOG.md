# Журнал изменений / Changelog

## 1.0.0

| Русский | English |
| --- | --- |
| В главном меню сначала идут действия, затем ловушки. Три способа сохранения находятся в одном подменю. | Actions precede decoys on the home screen. Three save/apply options share a submenu. |
| После применения списка датчик отмечает начало нового инвентаря. Удалённые ловушки исчезают из активной таблицы без удаления событий. | Applying the decoy list starts a new inventory for this sensor. Removed rows disappear from current inventory; past interactions remain intact. |
| Только `sudo honeypot routes` выводит команды для маршрутизатора. Автоматические комментарии всегда на английском. | Router instructions are printed only by `sudo honeypot routes`, with English-only generated comments. |
| Один сервер мониторинга принимает несколько датчиков. У каждого есть собственный SSH-ключ и стабильный ID; в дашборде есть фильтр датчика. | One monitoring server accepts multiple sensors. Each has a separate SSH key and stable ID; the dashboard includes a sensor selector. |
| Числовые версии SSH и HTTP дополняются именем продукта из профиля. Ответ HTTP 401 тоже сообщает версию; исправлен прежний неполный комментарий Linux SSH. | Numeric SSH and HTTP versions include the persona product name. HTTP 401 now carries its Server header; the incomplete legacy Linux SSH comment is normalized. |
| FTP и SMTP сообщают штатные приветствия, Telnet поддерживает ограниченный обмен опциями IAC, Redis возвращает стандартную ошибку числа аргументов без раскрытия данных. | Native FTP/SMTP greetings, bounded Telnet option negotiation and Redis argument handling improve service identification without disclosing protected data. |
