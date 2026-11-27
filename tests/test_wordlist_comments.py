import asyncio

from warden.core import Controller, scan_wordlist


def test_comment_skipping_matches_ffuf_flag_and_does_not_pollute_the_cache(tmp_path):
    words = tmp_path / 'words.txt'
    words.write_text('# licensed wordlist\npublic\nsearch\n')
    assert scan_wordlist(str(words), ignore_comments=True) == 2
    assert scan_wordlist(str(words)) == 2
    asyncio.run(Controller._check_wordlist('ffuf', {
        'wordlist': str(words), 'ignore_wordlist_comments': True}))
    asyncio.run(Controller._check_wordlist('ffuf', {'wordlist': str(words)}))


def test_comment_option_preserves_arbitrary_payloads(tmp_path):
    words = tmp_path / 'words.txt'
    words.write_text('# license\npublic\n../outside\n')
    assert scan_wordlist(str(words), ignore_comments=True) == 2
    words.write_text('# license\npublic\nreset-password\n')
    assert scan_wordlist(str(words), ignore_comments=True) == 2
    words.write_text('# license\npublic#fragment\n')
    assert scan_wordlist(str(words), ignore_comments=True) == 1


def test_comment_only_wordlist_does_not_count_as_parameters(tmp_path):
    words = tmp_path / 'words.txt'
    words.write_text('# comment\n\n')
    assert scan_wordlist(str(words), ignore_comments=True) == 0


def test_ffuf_inline_comments_and_dirsearch_expansion_order_match_native_behavior(tmp_path):
    words = tmp_path / 'words.txt'
    words.write_text('  # header\npublic # documentation\nsearch\n')
    assert scan_wordlist(str(words), ignore_comments=True) == 2
    words.write_text('# header %EXT%\npublic\n')
    assert scan_wordlist(str(words), ignore_comments=True, dirsearch_extensions=True) == 2
    words.write_text('\t# FFUF does not strip tabs before a header marker\n')
    assert scan_wordlist(str(words), ignore_comments=True) == 1
