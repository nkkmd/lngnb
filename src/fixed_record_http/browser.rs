//! 公開目録・検索結果と、完全固定IDで指定した版の閲覧。
use super::*;
use crate::{
    citation::FixedReference,
    storage::{CitationDirection, CitationQuery, FixedView, listing::Page},
};
use std::fmt::Write as _;

pub(super) const HTML: &str = "text/html; charset=utf-8";
pub(super) const CSS: &str = "text/css; charset=utf-8";
pub(super) const HEADERS: &str = concat!(
    "Content-Security-Policy: default-src 'none'; style-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'\r\n",
    "X-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n",
);
const INLINE_TEXT_LIMIT: u64 = 256 * 1024;
const STYLE: &str = include_str!("browser.css");

pub(super) fn handles(path: &str) -> bool {
    matches!(path, "/" | "/web.css" | "/view" | "/untrusted") || download_path(path)
}

pub(super) fn download_path(path: &str) -> bool {
    path.starts_with("/view/") || path.starts_with("/untrusted/")
}

pub(super) fn route(
    writer: &mut RecordWriter,
    gate: DistributionGate,
    method: &str,
    (path, query): (&str, Option<&str>),
    (deadline, base): (Option<Instant>, Option<&PublicBaseUrl>),
    send: impl FnOnce(u16, &'static str, &[u8], Option<&FixedRecordState>) -> io::Result<()>,
) -> Result<(), StorageError> {
    if method != "GET" {
        return send(405, JSON, METHOD_NOT_ALLOWED, None).map_err(StorageError::Io);
    }
    if path == "/web.css" && query.is_none() {
        return send(200, CSS, STYLE.as_bytes(), None).map_err(StorageError::Io);
    }
    if path == "/" {
        let (status, page) = catalog(writer, gate, query, deadline)?;
        return send(status, HTML, page.as_bytes(), None).map_err(StorageError::Io);
    }
    if let Some((fixed, direction)) = citation_path(path) {
        let (status, page) = citation_page(writer, gate, fixed, direction, query, deadline)?;
        return match page {
            Some(page) => send(status, HTML, page.as_bytes(), None).map_err(StorageError::Io),
            None => unavailable(send),
        };
    }
    let untrusted = path == "/untrusted" || path.starts_with("/untrusted/");
    let prefix = if untrusted { "untrusted" } else { "view" };
    let pasted = matches!(path, "/view" | "/untrusted");
    if untrusted && pasted && query.is_none() {
        let page = html(
            "起点未確認の資料",
            "web.css",
            &format!(
                r#"<main><p><a href="./">通常公開の目録</a></p>
            <h1>起点未確認の資料</h1>
            <p>このリレーが未確認公開を許可した版を、完全固定参照で開きます。</p>
            {}</main>"#,
                reference_form(prefix),
            ),
        );
        return send(200, HTML, page.as_bytes(), None).map_err(StorageError::Io);
    }
    let reference = if pasted {
        query
            .and_then(listing_fields)
            .filter(|fields| fields.len() == 1)
            .and_then(|fields| FixedReference::parse(fields.get("reference")?))
    } else {
        fixed_path(path, prefix).filter(|_| query.is_none())
    };
    let Some(reference) = reference else {
        return unavailable(send);
    };
    let (knowledge, genesis, revision) = reference.ids();
    let scope = fixed_scope(genesis, untrusted);
    let Some(view) = writer.prepare_fixed_view(
        reference.ids(),
        (gate, scope),
        Some(INLINE_TEXT_LIMIT),
        deadline,
    )?
    else {
        return unavailable(send);
    };
    let root = if pasted { "./" } else { "../../../" };
    let revision_prefix = if pasted {
        format!("{prefix}/{knowledge}/{genesis}/")
    } else {
        String::new()
    };
    let download = if pasted {
        format!("{revision_prefix}{revision}?download=1")
    } else {
        "?download=1".to_owned()
    };
    let metadata = view
        .record
        .catalog_metadata()
        .map_err(|_| StorageError::Corrupt)?;
    let heading = title(metadata.get("titles"), "固定版");
    let (navigation, information, record_scope, citation) = if untrusted {
        (
            format!(r#"<a href="{root}untrusted">起点未確認の資料</a>"#),
            "<p><strong>起点未確認</strong> このリレーで発行元の起点は採用されていません。</p>",
            "&amp;scope=untrusted",
            String::new(),
        )
    } else {
        (
            format!(r#"<a href="{root}">目録</a>"#),
            "",
            "",
            format!(
                r#"{}<nav aria-label="引用関係"><a href="{revision_prefix}{revision}/citations">引用先</a>
                <a href="{revision_prefix}{revision}/cited-by">引用元</a></nav>"#,
                citation_html(reference, base)
            ),
        )
    };
    let payload = payload_html(&view, &download)?;
    let history = history_html(&view, root, &revision_prefix, untrusted);
    let body = format!(
        r#"<main><p>{navigation}</p><h1>{}</h1>{information}{}
        <dl><dt>資料ID</dt><dd><code>{knowledge}</code></dd>
        <dt>起点ID</dt><dd><code>{genesis}</code></dd>
        <dt>版ID</dt><dd><code>{revision}</code></dd></dl>
        <p><a href="{root}v1/records/{revision}?genesis_id={genesis}{record_scope}">署名済みRecord</a></p>
        {citation}{payload}{history}</main>"#,
        escape(heading),
        summary(metadata.get("summaries")),
    );
    let page = html(heading, &format!("{root}web.css"), &body);
    send(200, HTML, page.as_bytes(), Some(&view.state)).map_err(StorageError::Io)
}

fn citation_path(path: &str) -> Option<(FixedReference, CitationDirection)> {
    let (fixed, suffix) = path.rsplit_once('/')?;
    let direction = match suffix {
        "citations" => CitationDirection::Outgoing,
        "cited-by" => CitationDirection::Incoming,
        _ => return None,
    };
    Some((fixed_path(fixed, "view")?, direction))
}

fn citation_page(
    writer: &mut RecordWriter,
    gate: DistributionGate,
    reference: FixedReference,
    direction: CitationDirection,
    query: Option<&str>,
    deadline: Option<Instant>,
) -> Result<(u16, Option<String>), StorageError> {
    let (heading, label, suffix) = match direction {
        CitationDirection::Outgoing => ("引用先", "版", "citations"),
        CitationDirection::Incoming => ("引用元", "資料", "cited-by"),
    };
    let (_, _, revision) = reference.ids();
    let render = |status, content: &str| {
        let main = format!(
            r#"<main><p><a href="../{revision}">固定版に戻る</a></p>
            <h1>{heading}</h1>{content}</main>"#,
        );
        (status, Some(html(heading, "../../../../web.css", &main)))
    };
    let (token, cursor) = match query {
        None => (None, None),
        Some(query) => {
            let Some(fields) = listing_fields(query) else {
                return Ok(render(400, "<p>ページの指定を確認してください。</p>"));
            };
            if fields.contains_key("page_size") {
                return Ok(render(400, "<p>ページの指定を確認してください。</p>"));
            }
            let Some((_, token, cursor)) = parse_pagination(fields) else {
                return Ok(render(400, "<p>ページの指定を確認してください。</p>"));
            };
            (token, cursor)
        }
    };
    let request = CitationQuery {
        reference,
        direction,
        page_size: 20,
        browser: true,
    };
    match writer.citation_page(request, token, cursor, gate, deadline) {
        Ok(Page::Available(json)) => {
            let page = serde_json::from_str(&json).map_err(|_| StorageError::Corrupt)?;
            Ok(render(200, &citation_results(page, label)?))
        }
        Ok(Page::Hidden) => Ok((404, None)),
        Ok(Page::Invalid) => Ok(render(
            409,
            &format!(
                r#"<p>公開範囲が変わったか、ページの有効期限が切れました。<a href="{suffix}">最初のページに戻る</a></p>"#
            ),
        )),
        Err(
            StorageError::BudgetExceeded
            | StorageError::EvaluationInputPending
            | StorageError::Corrupt
            | StorageError::RandomUnavailable,
        ) => Ok(render(
            503,
            "<p>引用関係を確認できません。少し待ってから再度お試しください。</p>",
        )),
        Err(error) => Err(error),
    }
}

fn citation_results(page: serde_json::Value, label: &str) -> Result<String, StorageError> {
    let mut out = match page["count"].as_str() {
        Some(count) => format!("<p>このリレーの通常公開範囲で {}{label}</p>", escape(count)),
        None => "<p>このリレーの通常公開範囲を調査中です。件数は未確定です。</p>".to_owned(),
    };
    let items = page["items"].as_array().ok_or(StorageError::Corrupt)?;
    if !items.is_empty() {
        out.push_str(r#"<ul class="catalog">"#);
        for item in items {
            let id = |name: &str, kind| {
                Id::parse(kind, item[name].as_str().ok_or(StorageError::Corrupt)?)
                    .map_err(|_| StorageError::Corrupt)
            };
            let knowledge = id("knowledge_id", Kind::Knowledge)?;
            let genesis = id("genesis_record_id", Kind::Record)?;
            let revision = id("revision_record_id", Kind::Record)?;
            write!(out, r#"<li><a href="../../../{knowledge}/{genesis}/{revision}"><code>{revision}</code></a>"#)
                .expect("writing to String cannot fail");
            if let Some(intent) = item["intent"].as_str() {
                write!(out, "<p>引用意図（発行者の記述） {}</p>", escape(intent))
                    .expect("writing to String cannot fail");
            }
            out.push_str("</li>");
        }
        out.push_str("</ul>");
    }
    if let Some(cursor) = page["next_cursor"].as_str() {
        let token = page["snapshot_id"].as_str().ok_or(StorageError::Corrupt)?;
        write!(
            out,
            r#"<nav aria-label="ページ"><a href="?snapshot_id={}&amp;cursor={}">次のページ</a></nav>"#,
            encode_query_value(token),
            encode_query_value(cursor),
        ).expect("writing to String cannot fail");
    }
    Ok(out)
}

fn citation_html(reference: FixedReference, base: Option<&PublicBaseUrl>) -> String {
    let (knowledge, genesis, revision) = reference.ids();
    let (reference, location) =
        match base.and_then(|base| base.fixed_citation(knowledge, genesis, revision)) {
            Some(citation) => (
                citation.reference,
                format!(
                    r#"<dt>閲覧URL</dt><dd><code>{}</code></dd>"#,
                    escape(&citation.url)
                ),
            ),
            None => (reference.to_string(), String::new()),
        };
    format!(
        r#"<section aria-labelledby="citation"><h2 id="citation">固定引用</h2>
        <dl><dt>可搬文字列</dt><dd><code>{reference}</code></dd>{location}</dl></section>"#,
    )
}

fn history_html(view: &FixedView, root: &str, revision_prefix: &str, untrusted: bool) -> String {
    let FixedRecordState {
        knowledge, genesis, ..
    } = view.state;
    let mut out =
        String::from(r#"<section aria-labelledby="history"><h2 id="history">親履歴と分岐</h2>"#);
    if !untrusted {
        write!(out, r#"<p><a href="{root}?knowledge_id={knowledge}&amp;genesis_id={genesis}">このリレーの公開候補を見る</a></p>"#)
            .expect("writing to String cannot fail");
    }
    match &view.parents {
        None => out.push_str("<p>親履歴を確認できませんでした。</p>"),
        Some(parents) if parents.is_empty() => out.push_str("<p>この版に親はありません。</p>"),
        Some(parents) => {
            out.push_str("<ul>");
            for (id, available) in parents {
                if *available {
                    write!(
                        out,
                        r#"<li><a href="{revision_prefix}{id}"><code>{id}</code></a></li>"#
                    )
                    .expect("writing to String cannot fail");
                } else {
                    write!(
                        out,
                        "<li><code>{id}</code>（親Recordを公開経路から取得できません）</li>"
                    )
                    .expect("writing to String cannot fail");
                }
            }
            out.push_str("</ul>");
        }
    }
    out.push_str("</section>");
    out
}

fn payload_html(view: &FixedView, download: &str) -> Result<String, StorageError> {
    let media = view
        .record
        .payload_media_type()
        .map_err(|_| StorageError::Corrupt)?;
    let media = if media.is_empty() { "未指定" } else { media };
    let mut out = format!(
        r#"<section aria-labelledby="payload"><h2 id="payload">本文</h2><p>宣言媒体型 <code>{}</code></p>"#,
        escape(media),
    );
    match view.payload.as_deref() {
        Some("verified") => {
            write!(out, r#"<p><a href="{download}">本文をダウンロード</a></p>"#)
                .expect("writing to String cannot fail");
            if let Some((file, length)) = &view.file {
                let mut bytes = vec![0; *length as usize];
                let mut reader = file;
                reader.read_exact(&mut bytes)?;
                if let Ok(text) = std::str::from_utf8(&bytes) {
                    out.push_str("<pre><code>");
                    out.push_str(&escape(text));
                    out.push_str("</code></pre>");
                }
            }
        }
        Some("missing") => out.push_str("<p>本文未取得</p>"),
        _ => out.push_str("<p>本文取得不可</p>"),
    }
    out.push_str("</section>");
    Ok(out)
}

pub(super) fn prepare_download(
    writer: &mut RecordWriter,
    gate: DistributionGate,
    path: &str,
    deadline: Instant,
) -> Result<Option<(std::fs::File, u64, Id)>, StorageError> {
    let untrusted = path.starts_with("/untrusted/");
    let prefix = if untrusted { "untrusted" } else { "view" };
    let Some(reference) = fixed_path(path, prefix) else {
        return Ok(None);
    };
    let scope = fixed_scope(reference.ids().1, untrusted);
    let Some(view) =
        writer.prepare_fixed_view(reference.ids(), (gate, scope), None, Some(deadline))?
    else {
        return Ok(None);
    };
    let Some((file, length)) = view.file else {
        return Ok(None);
    };
    let (blob, _) = view
        .record
        .revision_payload()
        .map_err(|_| StorageError::Corrupt)?
        .ok_or(StorageError::Corrupt)?;
    Ok(Some((file, length, blob)))
}

fn unavailable(
    send: impl FnOnce(u16, &'static str, &[u8], Option<&FixedRecordState>) -> io::Result<()>,
) -> Result<(), StorageError> {
    // 不存在・非公開・三ID不一致で同じ表示を使う。
    send(404, JSON, UNAVAILABLE, None).map_err(StorageError::Io)
}

fn fixed_scope(genesis_id: Id, untrusted: bool) -> FixedRecordScope {
    if untrusted {
        FixedRecordScope::Untrusted { genesis_id }
    } else {
        FixedRecordScope::Public {
            genesis_id: Some(genesis_id),
        }
    }
}

fn fixed_path(path: &str, prefix: &str) -> Option<FixedReference> {
    let (route, rest) = path.strip_prefix('/')?.split_once('/')?;
    if route != prefix {
        return None;
    }
    let mut parts = rest.split('/');
    let knowledge = Id::parse(Kind::Knowledge, parts.next()?).ok()?;
    let genesis = Id::parse(Kind::Record, parts.next()?).ok()?;
    let revision = Id::parse(Kind::Record, parts.next()?).ok()?;
    if parts.next().is_some() {
        return None;
    }
    FixedReference::new(knowledge, genesis, revision)
}

fn catalog(
    writer: &mut RecordWriter,
    gate: DistributionGate,
    query: Option<&str>,
    deadline: Option<Instant>,
) -> Result<(u16, String), StorageError> {
    // HTMLフォームによる application/x-www-form-urlencoded を受ける。
    let query = query.unwrap_or_default().replace('+', "%20");
    let mut fields = if query.is_empty() {
        std::collections::BTreeMap::new()
    } else {
        let Some(fields) = listing_fields(&query) else {
            return Ok((
                400,
                catalog_html("", None, "<p>検索条件を確認してください。</p>"),
            ));
        };
        fields
    };
    let q = fields.remove("q").unwrap_or_default();
    let invalid = || {
        (
            400,
            catalog_html("", None, "<p>検索条件を確認してください。</p>"),
        )
    };
    let branch = match (fields.remove("knowledge_id"), fields.remove("genesis_id")) {
        (None, None) => None,
        (Some(knowledge), Some(genesis)) if q.is_empty() => {
            let (Ok(knowledge), Ok(genesis)) = (
                Id::parse(Kind::Knowledge, &knowledge),
                Id::parse(Kind::Record, &genesis),
            ) else {
                return Ok(invalid());
            };
            Some((knowledge, genesis))
        }
        _ => return Ok(invalid()),
    };
    let knowledge = branch.map(|(id, _)| id.to_string());
    let search = if q.is_empty() && branch.is_none() {
        None
    } else {
        match MetadataQuery::parse(
            (!q.is_empty()).then_some(q.as_str()),
            knowledge.as_deref(),
            None,
            None,
            None,
        ) {
            Ok(terms) => Some(SearchQuery {
                terms,
                history: false,
            }),
            Err(_) => {
                return Ok((
                    400,
                    catalog_html(&q, None, "<p>検索語を確認してください。</p>"),
                ));
            }
        }
    };
    if fields.contains_key("page_size") {
        return Ok(invalid());
    }
    let Some((_, snapshot, cursor)) = parse_pagination(fields) else {
        return Ok(invalid());
    };
    let selection = CatalogSelection {
        scope: FixedRecordScope::Public {
            genesis_id: branch.map(|(_, genesis)| genesis),
        },
        search: search.as_ref(),
        browser: true,
        deadline,
    };
    match writer.catalog_page(selection, 20, snapshot, cursor, gate) {
        Ok(Some(json)) => {
            let page: serde_json::Value =
                serde_json::from_str(&json).map_err(|_| StorageError::Corrupt)?;
            Ok((200, catalog_html(&q, branch, &results(&page, &q, branch)?)))
        }
        Ok(None) if branch.is_some() && snapshot.is_none() => Ok((
            404,
            catalog_html(&q, branch, "<p>公開候補を取得できません。</p>"),
        )),
        Ok(None) => Ok((
            409,
            catalog_html(
                &q,
                branch,
                "<p>このページの有効期限が切れたか、公開範囲が変わりました。もう一度検索してください。</p>",
            ),
        )),
        Err(
            StorageError::BudgetExceeded
            | StorageError::EvaluationInputPending
            | StorageError::RandomUnavailable
            | StorageError::UnresolvedFailure,
        ) => Ok((
            503,
            catalog_html(
                &q,
                branch,
                "<p>目録を取得できません。少し待ってから再度お試しください。</p>",
            ),
        )),
        Err(error) => Err(error),
    }
}

fn results(
    page: &serde_json::Value,
    q: &str,
    branch: Option<(Id, Id)>,
) -> Result<String, StorageError> {
    let items = page["items"].as_array().ok_or(StorageError::Corrupt)?;
    if items.is_empty() {
        return Ok("<p>表示できる資料はありません。</p>".into());
    }
    let mut body = String::from(r#"<ul class="catalog">"#);
    for item in items {
        let get_id = |key: &str, kind| {
            Id::parse(kind, item[key].as_str().ok_or(StorageError::Corrupt)?)
                .map_err(|_| StorageError::Corrupt)
        };
        let knowledge = get_id("knowledge_id", Kind::Knowledge)?;
        let genesis = get_id("genesis_record_id", Kind::Record)?;
        let revision = get_id("revision_id", Kind::Record)?;
        let status = match item["payload_status"].as_str() {
            Some("verified") => "本文あり",
            Some("missing") => "本文未取得",
            Some("unavailable") => "本文取得不可",
            _ => return Err(StorageError::Corrupt),
        };
        let title = title(item.get("titles"), "無題");
        write!(
            body,
            r#"<li><h2><a href="view/{knowledge}/{genesis}/{revision}">{}</a></h2>{}
            <p class="status">{status} · <code>{revision}</code></p></li>"#,
            escape(title),
            summary(item.get("summaries")),
        )
        .expect("writing to String cannot fail");
    }
    body.push_str("</ul>");
    if let Some(cursor) = page["next_cursor"].as_str() {
        let token = page["snapshot_id"].as_str().ok_or(StorageError::Corrupt)?;
        let filter = match branch {
            Some((knowledge, genesis)) => format!("knowledge_id={knowledge}&genesis_id={genesis}"),
            None => format!("q={}", encode_query_value(q)),
        };
        let link = format!(
            "?{filter}&snapshot_id={}&cursor={}",
            encode_query_value(token),
            encode_query_value(cursor)
        );
        write!(
            body,
            r#"<nav aria-label="ページ"><a href="{}">次のページ</a></nav>"#,
            escape(&link)
        )
        .expect("writing to String cannot fail");
    }
    Ok(body)
}

fn title<'a>(value: Option<&'a serde_json::Value>, fallback: &'a str) -> &'a str {
    value
        .and_then(serde_json::Value::as_object)
        .and_then(|values| {
            values
                .get("ja")
                .and_then(serde_json::Value::as_str)
                .filter(|text| !text.is_empty())
                .or_else(|| {
                    values
                        .values()
                        .filter_map(serde_json::Value::as_str)
                        .find(|text| !text.is_empty())
                })
        })
        .unwrap_or(fallback)
}

fn summary(value: Option<&serde_json::Value>) -> String {
    let text = title(value, "");
    if text.is_empty() {
        String::new()
    } else {
        // 長い要約は目録で抄録表示し、行の表示量を抑える。
        let mut preview = text.chars().take(300).collect::<String>();
        if preview.len() < text.len() {
            preview.push('…');
        }
        format!("<p>{}</p>", escape(&preview))
    }
}

fn reference_form(action: &str) -> String {
    format!(
        r#"<form method="get" action="{action}"><label for="reference">完全固定参照</label>
        <div class="search"><input id="reference" name="reference" type="text" maxlength="178" autocapitalize="none" spellcheck="false" required>
        <button type="submit">固定版を開く</button></div></form>"#,
    )
}

fn catalog_html(q: &str, branch: Option<(Id, Id)>, result: &str) -> String {
    if let Some((knowledge, genesis)) = branch {
        let content = format!(
            r#"<main><p><a href="./">目録</a></p><h1>このリレーの公開候補</h1>
            <dl><dt>資料ID</dt><dd><code>{knowledge}</code></dd>
            <dt>起点ID</dt><dd><code>{genesis}</code></dd></dl>{result}</main>"#,
        );
        return html("このリレーの公開候補", "web.css", &content);
    }
    let content = format!(
        r#"<main><h1>資料を探す</h1>
        <form method="get"><label for="q">タイトル・要約・タグ</label>
        <div class="search"><input id="q" name="q" type="search" value="{}" maxlength="4096">
        <button type="submit">検索</button></div></form>
        {}<p><a href="untrusted">起点未確認の資料を開く</a></p>
        <section aria-labelledby="results"><h2 id="results">{}</h2>{result}</section></main>"#,
        escape(q),
        reference_form("view"),
        if q.is_empty() {
            "目録"
        } else {
            "検索結果"
        },
    );
    html("資料を探す", "web.css", &content)
}

fn html(title: &str, stylesheet: &str, content: &str) -> String {
    format!(
        r#"<!doctype html><html lang="ja"><meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>{} · lngnb</title><link rel="stylesheet" href="{stylesheet}">
        <body><header>lngnb</header>{content}</body></html>"#,
        escape(title),
    )
}

fn escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            _ => escaped.push(c),
        }
    }
    escaped
}

fn encode_query_value(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) {
            encoded.push(char::from(byte));
        } else {
            write!(encoded, "%{byte:02X}").expect("writing to String cannot fail");
        }
    }
    encoded
}
