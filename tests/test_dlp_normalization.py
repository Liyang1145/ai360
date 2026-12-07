"""检测视图（dlp_normalization）的单元测试：位置映射、边界与 fail-closed 行为。"""
import base64
import time

import pytest

import dlp_evasion_corpus as corpus
from dlp_normalization import (
    MAX_VIEW_LENGTH, NormalizationRefused, armor_outcome, classify_with_views, detection_view,
    most_restrictive,
)


def test_unchanged_text_is_identity():
    for text in ('hello world', 'line1\r\nline2\n', '\t-----BEGIN-----\n'):
        view = detection_view(text)
        assert view.text == text and not view.changed
        assert view.original_span(0, len(text)) == (0, len(text))


@pytest.mark.parametrize('char', ['\u200b', '\u200c', '\u200d', '\u2060', '\ufeff', '\u00ad', '\u180e',
                                  '\ufe0f', '\U000e0061', '\u3164', '\u034f', '\u200e', '\u200f',
                                  '\u202a', '\u202c', '\u2066', '\u2069'])
def test_ignorable_characters_are_removed_and_mapped(char):
    text = 'ab' + char + 'cd'
    view = detection_view(text)
    assert view.text == 'abcd'
    # 视图中的 "bc" 映射回原文时必须覆盖中间被删掉的字符。
    assert view.original_span(1, 3) == (1, 4)


def test_nfkc_homoglyph_digits_and_dashes():
    assert detection_view('ｇｈｐ＿').text == 'ghp_'
    assert detection_view('\U0001d420\U0001d421\U0001d429').text == 'ghp'
    assert detection_view('gh\u0440_ \u0391\u03a1\u0399').text == 'ghp_ API'
    assert detection_view('\u0661\u0663\u0668').text == '138'          # Arabic-Indic digits
    assert detection_view('a\u2014b\u2212c\uff0dd').text == 'a-b-c-d'
    assert detection_view('g\u0301hp').text == 'ghp'                    # combining mark on ASCII
    assert detection_view('中文，标点：').text == '中文,标点:'


def test_chinese_and_other_scripts_are_otherwise_kept():
    text = '中文内容 العربية עברית 한국어 日本語'
    assert detection_view(text).text == text


def test_bidi_override_is_refused_even_when_encoded():
    for text in ('a\u202eb', 'a\u202db', 'a&#8238;b', 'a%E2%80%AEb'):
        with pytest.raises(NormalizationRefused):
            detection_view(text)


def test_html_and_percent_decoding_map_to_encoded_span():
    view = detection_view('x&#103;&#x68;p&lowbar;y')
    assert view.text == 'xghp_y'
    assert view.original_span(1, 2) == (1, 7)          # "g" <- "&#103;"
    view = detection_view('a%E6%89%8Bb')
    assert view.text == 'a手b'
    assert view.original_span(1, 2) == (1, 10)


def test_invalid_percent_and_unknown_entities_are_kept():
    assert detection_view('100%FF%').text == '100%FF%'
    assert detection_view('&notanentity; &amp').text == '&notanentity; &amp'


def test_nested_encoding_is_bounded():
    assert detection_view('%255F').text == '_'               # 两层
    assert detection_view('%25255F').text == '_'             # 三层
    with pytest.raises(NormalizationRefused):
        detection_view('%2525255F')                          # 四层：fail closed


def test_base64_only_printable_text_outside_armor():
    hello = base64.b64encode('手机: 13800138000'.encode()).decode()
    view = detection_view('x ' + hello + ' y')
    assert view.text == 'x 手机: 13800138000 y'
    assert view.original_span(2, 4) == (2, 2 + len(hello))
    binary = base64.b64encode(bytes(range(200, 248))).decode()
    assert detection_view(binary).text == binary
    short = base64.b64encode(b'hi').decode()
    assert detection_view(short).text == short
    # PEM 正文绝不解码：仓库演示用的 RSA 正文恰好是可打印文本的 base64。
    from m2_demo_host import RESTRICTED
    assert detection_view(RESTRICTED).text == RESTRICTED


@pytest.mark.parametrize('text,joined', [
    ('138 0013 8000', '13800138000'),
    ('138-0013-8000', '13800138000'),
    ('138.0013.8000', '13800138000'),
    ('138、0013、8000', '13800138000'),
    ('1 3 8 0 0 1 3 8 0 0 0', '13800138000'),
    ('138 0013 8000 139 0013 9000', '13800138000 13900139000'),
    ('110105 19491231 002X', '11010519491231002X'),
    ('1101 0519 4912 3100 2X', '11010519491231002X'),
])
def test_digit_groups_join_only_for_phone_and_id_shapes(text, joined):
    assert detection_view(text).text == joined


@pytest.mark.parametrize('text', [
    '13,800,138,000', '2024-01-15', '15 18 20 19 17 1', '1.13812345678', '192.168.100.200',
    '12 34 56 78 90 1', '1 2 3 4 5 6 7 8 9 0 1 2', '128 0013 8000',
])
def test_digit_groups_not_joined_otherwise(text):
    assert detection_view(text).text == text


def test_split_token_rejoined_only_at_exact_length():
    token = corpus.gh_classic()
    view = detection_view(token[:18] + '\n    ' + token[18:])
    assert view.text == token
    assert detection_view(token + '\nmore').text == token + '\nmore'
    prose = 'ghp_ followed by thirty six letters and digits'
    assert detection_view(prose).text == prose
    short_pieces = 'ghp_abc def ghi jkl mno pqr stu vwx yz0 123'
    assert detection_view(short_pieces).text == short_pieces


def test_single_line_and_json_pem_are_resplit():
    lines = corpus.pkcs8().split('\n')
    view = detection_view(' '.join(lines))
    assert [line for line in view.text.split('\n') if line] == lines
    escaped = '{"k": "' + '\\n'.join(lines).replace('/', '\\/') + '\\n"}'
    view = detection_view(escaped)
    assert lines[0] in view.text.split('\n') and lines[-1] in view.text.split('\n')


def test_armor_outcome_requires_key_material():
    pem = corpus.rsa()
    assert armor_outcome(pem) == 4
    assert armor_outcome('\n'.join(pem.split('\n')[:2])) == 4             # truncated
    assert armor_outcome(pem.split('\n', 1)[1]) == 4                       # BEGIN cut off
    assert armor_outcome(corpus._pem('PGP PRIVATE' + ' KEY BLOCK', 'pgp')) == 3
    assert armor_outcome('-----BEGIN PRIVATE' + ' KEY----- 请勿粘贴') == 0
    assert armor_outcome('BEGIN PRIVATE KEY') == 0


def test_mapped_spans_merge_containment_and_refuse_partial_overlap():
    token = corpus.gh_classic()
    wrapped = base64.b64encode((token + ' ' + token).encode()).decode()
    view = detection_view(wrapped)
    first = view.text.index(token)
    second = view.text.index(token, first + 1)
    spans = view.map_spans([(first, first + 40, 'a'), (second, second + 40, 'b')])
    assert spans == [(0, len(wrapped), 'a')]
    view = detection_view('ab\u200bcd')
    with pytest.raises(NormalizationRefused):
        view.map_spans([(0, 3, 'x'), (2, 4, 'y')])


def test_view_size_is_bounded():
    with pytest.raises(NormalizationRefused):
        detection_view('\ufdfa' * 2048)          # NFKC 扩展为 18 个字符
    assert len(detection_view('\ufdfa' * 3).text) <= MAX_VIEW_LENGTH


@pytest.mark.parametrize('text', [
    '-' * 2048, 'A' * 2048, '=' * 2048, '%' * 2048, '&#' * 1024, '1-' * 1024, 'ghp_' * 512,
    'a\n' * 1024, '1 ' * 1023 + 'X', '-----BEGIN ' * 186, '中文内容，测试。' * 256,
    ('ghp_ＡＢＣ&#x41;%41\u200b138-0013-8000 ' * 60)[:2048],
])
def test_adversarial_inputs_are_fast(text):
    start = time.perf_counter()
    try:
        detection_view(text)
    except NormalizationRefused:
        pass
    assert time.perf_counter() - start < 0.25


def test_most_restrictive_precedence():
    assert most_restrictive([1, 1]) == 1
    assert most_restrictive([1, 7, 3]) == 3
    assert most_restrictive([12, 0]) == 0
    assert most_restrictive([1, 17]) == 17      # 后续新增的识别码同样不会被 CLEAR 覆盖
    assert most_restrictive([2, 7]) == 2


def test_classify_with_views_raw_and_view_both_count():
    seen = []

    def one(text):
        seen.append(text)
        return 7 if text == 'ghp' else 1
    assert classify_with_views(one, 'gh\u200bp') == 7
    assert seen == ['gh\u200bp', 'ghp']
    seen.clear()
    assert classify_with_views(one, 'plain') == 1
    assert seen == ['plain']                       # 视图未变化时只跑一次
    assert classify_with_views(one, 'x\u202ey') == 0
