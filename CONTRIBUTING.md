# Contributing Guidelines

Thank you for contributing to the **MITRE ATT&CK Technique Browser** project. Please follow the setup and workflow guidelines below before submitting changes.

## 1. Environment Setup

- Python 3.11.17 or higher is recommended.
- Install required dependencies:

```bash
pip install -r requirements.txt
```

- Run the application locally:

```bash
streamlit run WebIntro.py
```

- Note: If `enterprise-attack-20.0.json` is not placed in the project root, the application automatically falls back to `sample_attack.json`.

## 2. Git Branching & Pull Request Workflow

- Do not push directly to `main`. Create or work on a dedicated feature branch (e.g., `feature/data-loader`, `feature/search-filter`, `giao-dien-chinh`, `dung-attack-details`).
- Use clear commit prefixes such as `feat:`, `fix:`, `docs:`, `refactor:`, or `chore:`.
- Open a Pull Request into `main` for review after completing and testing your module.

## 3. Coding & Data Schema Conventions

- Keep module responsibilities separated:
  - `data_loader.py`: STIX/sample JSON parsing and `Technique` normalization
  - `search_engine.py`: indexing, keyword search, filtering, and sorting
  - `detail_view.py`: technique detail rendering and NumPy/Matplotlib statistics
  - `WebIntro.py`: Streamlit layout, sidebar controls, and CSV export
- Preserve the 8-key dictionary schema returned by `Technique.to_dict()` (`id`, `stix_id`, `name`, `description`, `platforms`, `tactics`, `url`, `mitigations`).
- Guard against missing or `None` values using defensive checks (`isinstance`, `.get()`, `safe_text`, `safe_list`).

## 4. Pre-Commit Verification

Before committing changes, verify:

1. Standalone module tests run without errors:
   ```bash
   python data_loader.py
   python search_engine.py
   ```
2. The Streamlit app starts cleanly and handles empty search results without exceptions.
