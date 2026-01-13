# MITRE Technique Lookup

Look up common MITRE ATT&CK techniques by ID, name, or tactic.

**More cybersecurity tools at [Entry To Cyber](https://entrytocyber.com)**

Tool page: https://entrytocyber.com/tools/mitre-technique-lookup/

---

## Features

- Search by technique ID, name, tactic, or keyword
- Quick list of common techniques
- JSON output for scripting
- Clean table output

## Installation

```bash
git clone https://github.com/soufnow/mitre-technique-lookup.git
cd mitre-technique-lookup
```

No dependencies - Python 3.6+ only.

## Usage

### Lookup by ID

```bash
python mitre_technique_lookup.py -i T1059
python mitre_technique_lookup.py T1059
```

### Lookup by Name or Tactic

```bash
python mitre_technique_lookup.py -n phishing
python mitre_technique_lookup.py -t persistence
```

### Keyword Search

```bash
python mitre_technique_lookup.py "credential"
```

### List All

```bash
python mitre_technique_lookup.py --list
```

### JSON Output

```bash
python mitre_technique_lookup.py -i T1059 -j
```

## Example Output

```
====================================================================
       MITRE ATT&CK TECHNIQUE LOOKUP
====================================================================
ID       Technique                          Tactic             Description
----------------------------------------------------------------------------
T1059    Command and Scripting Interpreter  Execution          Execute commands or scripts through interpreters

More tools: https://entrytocyber.com
====================================================================
```

## Options

| Flag | Description |
|------|-------------|
| `-i, --id` | Technique ID (e.g., T1059) |
| `-n, --name` | Technique name (e.g., phishing) |
| `-t, --tactic` | Tactic name (e.g., persistence) |
| `--list` | List all techniques |
| `-j, --json` | JSON output |
| `-q, --quiet` | Output rows only |

## Author

**Soufiane Taoufik** - [entrytocyber.com](https://entrytocyber.com)

## License

MIT License
