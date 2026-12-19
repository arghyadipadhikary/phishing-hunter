"""Terminal banner for Phishing Hunter."""
import os
import re
import sys

ANSI_RE = re.compile(r'\x1b\[[0-9;]*m')
RST = '\x1b[0m'

CREST = [
    ('  ', '╔══════════╗', '  '),
    ('  ', '║  ', '┌─', '()', '─┐', '  ║', '  '),
    ('  ', '║  ', '│ ', '┼┼', ' │', '  ║', '  '),
    ('  ', '║  ', '└─', '││', '─┘', '  ║', '  '),
    ('  ', '║    ', '││', '    ║', '  '),
    ('  ', '║ ', '/\\', ' ', '││', '    ║', '  '),
    ('  ', '║ ', '\\ \\', '', '││', '    ║', '  '),
    ('  ', '║  ', '\\_', '', '││', '    ║', '  '),
    ('  ', '║   ', '\\__/', '   ║', '  '),
    ('  ', '╚╗        ╔╝', '  '),
    ('   ', '╚╗      ╔╝', '   '),
    ('    ', '╚╗    ╔╝', '    '),
    ('     ', '╚════╝', '     '),
]

PHISHING = [
    '██████╗ ██╗  ██╗██╗███████╗██╗  ██╗██╗███╗   ██╗ ██████╗ ',
    '██╔══██╗██║  ██║██║██╔════╝██║  ██║██║████╗  ██║██╔════╝ ',
    '██████╔╝███████║██║███████╗███████║██║██╔██╗ ██║██║  ███╗',
    '██╔═══╝ ██╔══██║██║╚════██║██╔══██║██║██║╚██╗██║██║   ██║',
    '██║     ██║  ██║██║███████║██║  ██║██║██║ ╚████║╚██████╔╝',
    '╚═╝     ╚═╝  ╚═╝╚═╝╚══════╝╚═╝  ╚═╝╚═╝╚═╝  ╚═══╝ ╚═════╝ ',
]

HUNTER = [
    '██╗  ██╗██╗   ██╗███╗   ██╗████████╗███████╗██████╗      ',
    '██║  ██║██║   ██║████╗  ██║╚══██╔══╝██╔════╝██╔══██╗     ',
    '███████║██║   ██║██╔██╗ ██║   ██║   █████╗  ██████╔╝     ',
    '██╔══██║██║   ██║██║╚██╗██║   ██║   ██╔══╝  ██╔══██╗     ',
    '██║  ██║╚██████╔╝██║ ╚████║   ██║   ███████╗██║  ██║     ',
    '╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝   ╚═╝   ╚══════╝╚═╝  ╚═╝     ',
]

ASCII_FALLBACK = r"""+==============================================================================+
|    +----------+    ___  _  _ _ ___ _  _ _ _  _  ___                          |
|    |  .-().   |   | _ \| || | / __| || | | \| |/ __|                         |
|    |  | ++ |  |   |  _/| __ | \__ \ __ | | .` | (_ |                         |
|    |  '-||-'  |   |_|  |_||_|_|___/_||_|_|_|\_|\___|                         |
|    | /\ ||    |   ------------[ DEFENSIVE BRAND RECON ]------------          |
|    | \ \||    |    _  _ _   _ _  _ _____ ___ ___                             |
|    |  \_||    |   | || | | | | \| |_   _| __| _ \                            |
|    |  \__/    |   | __ | |_| | .` | | | | _||   /                            |
|     \        /    |_||_|\___/|_|\_| |_| |___|_|_\                            |
|      '------'                                                                |
+==============================================================================+
|  MODULES: [GENERATOR]  [DNS]  [CT LOGS]  [RDAP/WHOIS]  [CF-DNS]  [HTML/FAV]  |
+==============================================================================+"""

CYAN_GRAD = (51, 45, 39, 33, 27, 26)
RED_GRAD = (196, 197, 203, 209, 214, 220)


def _fg(code, text):
    return f'\x1b[38;5;{code}m{text}{RST}'


def _enable_vt_and_utf8():
    if hasattr(sys.stdout, 'reconfigure'):
        try:
            sys.stdout.reconfigure(encoding='utf-8')
        except Exception:
            pass
    if os.name == 'nt':
        try:
            import ctypes
            k32 = ctypes.windll.kernel32
            handle = k32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
            mode = ctypes.c_uint32()
            if k32.GetConsoleMode(handle, ctypes.byref(mode)):
                k32.SetConsoleMode(handle, mode.value | 0x0004)  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
        except Exception:
            pass


def _can_utf8():
    enc = getattr(sys.stdout, 'encoding', None) or 'ascii'
    try:
        '╔═█║╚╝'.encode(enc)
        return True
    except (LookupError, UnicodeEncodeError):
        return False


def _use_color():
    return bool(getattr(sys.stdout, 'isatty', lambda: False)()) and not os.environ.get('NO_COLOR')


def _style_crest_row(idx, use_color):
    parts = CREST[idx]
    plain = ''.join(parts)
    if not use_color:
        return plain
    shield = 45
    reticle = 248
    eye = 220
    hook = 196
    if idx in (0, 9, 10, 11, 12):
        return parts[0] + _fg(shield, parts[1]) + parts[2]
    if idx in (1, 2, 3):
        lpad, w_l, b_l, mid, b_r, w_r, rpad = parts
        mid_col = eye if idx == 1 else (reticle if idx == 2 else hook)
        return f'{lpad}{_fg(shield, w_l)}{_fg(reticle, b_l)}{_fg(mid_col, mid)}{_fg(reticle, b_r)}{_fg(shield, w_r)}{rpad}'
    if idx in (4, 8):
        lpad, w_l, mid, w_r, rpad = parts
        return f'{lpad}{_fg(shield, w_l)}{_fg(hook, mid)}{_fg(shield, w_r)}{rpad}'
    lpad, w_l, barb, gap, shaft, w_r, rpad = parts
    return f'{lpad}{_fg(shield, w_l)}{_fg(hook, barb)}{gap}{_fg(hook, shaft)}{_fg(shield, w_r)}{rpad}'


def render(use_color=None):
    _enable_vt_and_utf8()
    if not _can_utf8():
        return ASCII_FALLBACK
    if use_color is None:
        use_color = _use_color()

    frame = (lambda s: _fg(242, s)) if use_color else (lambda s: s)
    bar = frame('║')

    right = []
    for i, line in enumerate(PHISHING):
        right.append(_fg(CYAN_GRAD[i], line) if use_color else line)
    if use_color:
        right.append(_fg(240, '────────────────') + '\x1b[1;97m[ DEFENSIVE BRAND RECON ]\x1b[0m' + _fg(240, '────────────────'))
    else:
        right.append('────────────────[ DEFENSIVE BRAND RECON ]────────────────')
    for i, line in enumerate(HUNTER):
        right.append(_fg(RED_GRAD[i], line) if use_color else line)

    lines = [frame('╔' + '═' * 78 + '╗')]
    for i in range(13):
        c = _style_crest_row(i, use_color)
        lines.append(f'{bar} {c}  {right[i]}  {bar}')
    lines.append(frame('╠' + '═' * 78 + '╣'))
    if use_color:
        mods = '  '.join(_fg(43, f'[{m}]') for m in ('GENERATOR', 'DNS', 'CT LOGS', 'RDAP/WHOIS', 'CF-DNS', 'HTML/FAV'))
        footer = f'{_fg(245, "MODULES:")} {mods}'
    else:
        footer = 'MODULES: [GENERATOR]  [DNS]  [CT LOGS]  [RDAP/WHOIS]  [CF-DNS]  [HTML/FAV]'
    lines.append(f'{bar}  {footer}  {bar}')
    lines.append(frame('╚' + '═' * 78 + '╝'))
    return '\n'.join(lines)


def show():
    print(render())
