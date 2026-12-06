# Persistent Research Workspace and Islamic Source Configuration

## Workspace persistence

Use an explicit durable directory for each Research Core workspace:

```python
from engine.core import ResearchIntelligenceCore

with ResearchIntelligenceCore.open_workspace("/srv/forsell/workspaces/research-001") as core:
    print(core.workspace_path)
    print(core.graph_memory.database_path)
    print(core.graph_memory.integrity_check())
```

Or set `FORESELL_WORKSPACE_DIR` and call `ResearchIntelligenceCore.from_environment()`.

The workspace layout is:

- `graph-memory.sqlite3`: append-only research event log, immutable node versions, graph edges and indexes.
- `artifacts/`: content-addressed source snapshots, experiment inputs/results, receipts and research bundles.

The workspace directory must be owned by the current OS user and have owner-only permissions (0700). The artifact directory is separately permission-checked by the artifact store. SQLite uses WAL journaling and FULL synchronous mode. A clean core shutdown checkpoints the WAL. Reopening the same workspace reuses the same graph and artifact store.

Do not point this path at `/tmp`, an ephemeral container layer, or an unmounted CI directory if persistence across restarts is required. Production deployments must mount a durable volume, schedule off-host backups using `core.graph_memory.backup_to("/secure-backups/graph-memory.sqlite3")`, and periodically inspect `core.graph_memory.integrity_check()`. The backup uses SQLite's online backup API and atomically publishes the checked database. A successful integrity check detects SQLite corruption and event/projection inconsistencies; it is not a substitute for off-host backup retention or signed tamper evidence.

When a caller constructs `ResearchIntelligenceCore` around an externally managed `ContentAddressedArtifactStore`, that caller remains responsible for the store's lifetime. The core automatically opens Graph Memory beside that store unless a shared graph is injected.

## Quran Foundation Content APIs

Set these backend-only environment variables; never commit credentials:

- `QF_CLIENT_ID`
- `QF_CLIENT_SECRET`
- `QF_ENV=production` (or `prelive` for the limited test corpus)

The API client requests narrowly scoped Content API tokens:
- `content.hadith.read` for hadith references linked to an explicit Qur'an ayah key.
- `content.tafsirs.read` for tafsir resources.
- Existing Quran search uses the separately permissioned Search API.

New Quran Foundation backend/server applications receive granular Content scopes only where their Developer Console permissions grant them. If the token request returns insufficient scope/403, enable the corresponding Content API permission in the Developer Console. Do not silently fall back to deprecated unauthenticated endpoints.

Tafsir resource IDs default to the documented resources 169 (Tafsir Ibn Kathir) and 168 (Ma'arif al-Qur'an). Override with a comma-separated `QF_TAFSIR_RESOURCE_IDS` value. Each returned record preserves the provider's resource name, resource ID, language and ayah key.

Hadith retrieval is intentionally ayah-linked because that is the supported Quran Foundation endpoint. It preserves collection, book/chapter, hadith number/URN and every grading attribution returned by the provider. A database's grading is not silently promoted to forSell's independent authenticity ruling.

## Hadith source configuration

For exact references such as `Sahih al-Bukhari 5688` or `Sahih Muslim 2200`, set the backend-only `SUNNAH_COM_API_KEY` after requesting access through the official Sunnah.com API project. The adapter calls the documented `/hadiths/refs` endpoint; it does not claim that Sunnah.com offers general full-text search. Hadiths linked to an explicit Qur'an ayah can also be retrieved through Quran Foundation's `content.hadith.read` endpoint.

The two adapters preserve collection identifiers, book/chapter/hadith number, URN, language, and each source-supplied grader attribution. A grade is stored with the name of its grader. forSell does not independently authenticate the hadith merely by importing a provider record.

## Islamic scholarly bibliography and opinions

The built-in catalogue is a discovery index for classical and modern tafsir, hadith commentary, comparative fiqh and maqasid works. A catalogue entry is metadata only: it is not a retrieved quotation, a page-verified position, an ijma claim, or an empirical result.

A scholar's position may be registered only with a named scholar, named work, edition, exact locator and source URI using `register_scholar_opinion()`. Preserve disagreements and methodology. Do not merge different madhhab or scholarly positions into a synthetic consensus.

For cross-disciplinary hypotheses, Qur'an, hadith, tafsir, sharh, fiqh/fatwa, and modern empirical literature remain distinct source classes. Religious sources can motivate questions and define historical/ethical context. They do not, by themselves, establish a medical treatment effect, pharmacological mechanism, physical law or biological mechanism.
