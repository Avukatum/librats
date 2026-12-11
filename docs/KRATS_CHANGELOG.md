# История сетевого форка librats для KRats Search

Версии ниже — этапы приложения, не независимые версии пакета librats. Подробные исходные записи с SHA и результатами сохранены по неизменным ссылкам. Не считать исторический план реализованным.

| Этап | Изменение | Источник |
|---|---|---|
| v1–v3 | Первичная интеграция BEP33; базовая ревизия 439ef523d38aa3f537f3e5b6bce3b954adbb33d4 | [история](https://github.com/Avukatum/rats-search/blob/1a8ef2f7488d5d5a8f6ecbc8e59046356305492d/docs/archive/DEVELOPMENT-v21.1-original.md#L7-L37) |
| v6 | Повторное использование DHT scrape, разделение поиска адресов и статистики | [история](https://github.com/Avukatum/rats-search/blob/1a8ef2f7488d5d5a8f6ecbc8e59046356305492d/docs/archive/DEVELOPMENT-v21.1-original.md#L29-L37) |
| v7 | Голосование BEP42 | [история](https://github.com/Avukatum/rats-search/blob/1a8ef2f7488d5d5a8f6ecbc8e59046356305492d/docs/archive/DEVELOPMENT-v21.1-original.md#L38-L44) |
| v8 | PEX UAF: 29a24132718905ee8c389db27954f5bce17d5703 | [история](https://github.com/Avukatum/rats-search/blob/1a8ef2f7488d5d5a8f6ecbc8e59046356305492d/docs/archive/DEVELOPMENT-v21.1-original.md#L96-L104) |
| v9–v11 | BEP51 client, распределение нагрузки, диагностика | [история](https://github.com/Avukatum/rats-search/blob/1a8ef2f7488d5d5a8f6ecbc8e59046356305492d/docs/archive/DEVELOPMENT-v21.1-original.md#L107-L201) |
| v12 | c53dcba5a7e04ac3f7945592d1865ba446399ce2; независимые callback, direct get_peers, BEP9 | [история](https://github.com/Avukatum/rats-search/blob/1a8ef2f7488d5d5a8f6ecbc8e59046356305492d/docs/archive/DEVELOPMENT-v21.1-original.md#L261-L288) |
| v13–v17 | Настройки приложения, диагностика milestones, ёмкость пула | [история](https://github.com/Avukatum/rats-search/blob/1a8ef2f7488d5d5a8f6ecbc8e59046356305492d/docs/archive/DEVELOPMENT-v21.1-original.md#L359-L597) |
| v18 | 31c11f2 — ConnectionDiagnostics; исправление MSVC C2589 | [история](https://github.com/Avukatum/rats-search/blob/1a8ef2f7488d5d5a8f6ecbc8e59046356305492d/docs/archive/DEVELOPMENT-v21.1-original.md#L881-L924) |
| v19 | 1e1ff8bb8d0570e92056027dda89d5aa8a2e6c56 — pending TCP, 200/300 cap | [история](https://github.com/Avukatum/rats-search/blob/1a8ef2f7488d5d5a8f6ecbc8e59046356305492d/docs/archive/DEVELOPMENT-v21.1-original.md#L959-L976) |
| v20 | 6dd48e6c2757bbd5d66b3e913a528f913e351575 — inbound diagnostics | [история](https://github.com/Avukatum/rats-search/blob/1a8ef2f7488d5d5a8f6ecbc8e59046356305492d/docs/archive/DEVELOPMENT-v21.1-original.md#L1059-L1076) |
| v21/v21.1 | b53f6356790d222c0cef497d65e3eb1d8c2fb497 — omit BEP10 listen port for metadata-only | [история](https://github.com/Avukatum/rats-search/blob/1a8ef2f7488d5d5a8f6ecbc8e59046356305492d/docs/archive/DEVELOPMENT-v21.1-original.md#L1126-L1186) |

Интеграционная ревизия приложения v21.1: b53f6356790d222c0cef497d65e3eb1d8c2fb497. [Сетевые механизмы](KRATS_NETWORK.md). Сборка приложения Windows на 6120bf4 прошла CI; независимую полную приёмку библиотеки на Linux и натурный A/B не заявляем.

## v21.2 — оптимизация диагностики
Добавлены отдельный INFO detail gate временных BEP9-задач, накопительные агрегаты milestones, opt-in буферизация вывода. Код протоколов и лимиты не менялись. Проверка CI/натурная не выполнена.

Ревизия кода диагностики / gitlink v21.2: 301d6bfacf1017e0f8bb8823a09715a74c555b1a; последующие документальные коммиты не требуют изменения gitlink.

## v21.4 — LOG-001 (изменения исходников, проверка открыта)
Файловая ротация: проверка типа/ошибок файловых операций, прекращение сдвига при ошибке, повтор не чаще 5 с с продолжением незавершённого шага, предупреждение и отметка восстановления без рекурсии; физические байты с учётом CRLF Windows. Бюджет, формат и сетевые механизмы не меняются. Добавлены тесты многопоточной буферизованной записи, ошибки пути/восстановления и Windows-блокировки. Тесты пока не запускались.
