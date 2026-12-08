from warden.archive import provider_errors


def test_provider_errors_are_read_from_waymore_stderr_tags():
    # Captured from waymore 8.9 against a live target: exit code 0 throughout.
    lines = [
        'No value for "URLSCAN_API_KEY" in config.yml - consider adding',
        "Wayback - [ ERR ] Connection error for page  (saved 2918 URLs before error)",
        "URLScan - [ 429 ] Rate limit reached, retrying in 180 s",
        "AlienVault - [ 401 ] There was an unexpected response from the API",
        "",
    ]
    assert provider_errors(lines) == [
        "Wayback [ERR]: Connection error for page (saved 2918 URLs before error)",
        "URLScan [429]: Rate limit reached, retrying in 180 s",
        "AlienVault [401]: There was an unexpected response from the API",
    ]


def test_waymore_gets_no_config_file_without_provider_keys():
    # Every job runs with a private HOME, so waymore builds its own default
    # config. Handing it a config whose FILTER_URL is empty filtered every URL
    # out (the empty token matches everything) while the job exit code stayed 0.
    from warden.secrets import SecretStore

    store = object.__new__(SecretStore)
    store._values = {}
    assert store.tool_config("waymore") == {}
    store._values = {"VIRUSTOTAL_API_KEY": "redacted", "URLSCAN_API_KEY": ""}
    assert store.tool_config("waymore") == {"VIRUSTOTAL_API_KEY": "redacted"}


def test_provider_errors_ignore_urls_and_counts():
    assert provider_errors(["https://lab.test/", "Links found on Wayback Machine: 12"]) == []
