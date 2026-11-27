"""Formatting-only quote matching with offsets back to unchanged retained text."""

REPLACEMENTS = {'’': "'", '‘': "'", '“': '"', '”': '"', '–': '-', '—': '-'}


def _canonical(text, spans=None):
    chars, offsets = [], []
    for index, char in enumerate(text):
        span = spans[index] if spans is not None else (index, index + 1)
        char = ' ' if char.isspace() else REPLACEMENTS.get(char, char)
        if char == ' ' and chars and chars[-1] == ' ':
            offsets[-1] = (offsets[-1][0], span[1])
            continue
        chars.append(char)
        offsets.append(span)
    return ''.join(chars), offsets


def visible_markdown(text):
    """Render inline links/code only; never remove prose, negation or destinations as facts.

    Each visible character maps to the full original token span, keeping returned
    quotations valid raw substrings, including complete Markdown delimiters.
    """
    chars, spans, links = [], [], set()
    index = 0
    while index < len(text):
        if text[index] == '[':
            close = text.find('](', index + 1)
            if close >= 0 and '[' not in text[index + 1:close] and '\n' not in text[index + 1:close]:
                depth, end = 1, close + 2
                while end < len(text) and depth:
                    if text[end] == '\\' and end + 1 < len(text):
                        end += 2
                        continue
                    if text[end] == '(':
                        depth += 1
                    elif text[end] == ')':
                        depth -= 1
                    end += 1
                if depth == 0:
                    label = text[index + 1:close]
                    destination = text[close + 2:end - 1]
                    links.add((label, destination))
                    visible, _, nested_links = visible_markdown(label)
                    links.update(nested_links)
                    chars.extend(visible)
                    spans.extend([(index, end)] * len(visible))
                    index = end
                    continue
        if text[index] == '`':
            run = len(text[index:]) - len(text[index:].lstrip('`'))
            delimiter = '`' * run
            end = text.find(delimiter, index + run)
            if run <= 2 and end > index + run and '\n' not in text[index + run:end]:
                value = text[index + run:end]
                chars.extend(value)
                spans.extend([(index, end + run)] * len(value))
                index = end + run
                continue
            chars.extend(delimiter)
            spans.extend((pos, pos + 1) for pos in range(index, index + run))
            index += run
            continue
        chars.append(text[index])
        spans.append((index, index + 1))
        index += 1
    return ''.join(chars), spans, links


def match_retained_quote(body, quote):
    """Return actual source text, never a paraphrase or a synthesized quotation."""
    normalized, offsets = _canonical(body)
    needle, _ = _canonical(quote.strip())
    if not needle:
        return None
    start = normalized.find(needle)
    if start >= 0:
        return body[offsets[start][0]:offsets[start + len(needle) - 1][1]]
    visible_body, spans, source_links = visible_markdown(body)
    visible_quote, _, quote_links = visible_markdown(quote.strip())
    # Do not hide an invented/altered destination supplied by the model.
    if not quote_links.issubset(source_links):
        return None
    normalized, offsets = _canonical(visible_body, spans)
    needle, _ = _canonical(visible_quote)
    start = normalized.find(needle)
    if not needle or start < 0:
        return None
    return body[offsets[start][0]:offsets[start + len(needle) - 1][1]]
