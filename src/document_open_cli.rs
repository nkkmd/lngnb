//! 指定された公開リレーから完全固定参照に一致する署名済みRevisionを取得する。
use crate::{AppError, post_cli::https::Client};
use lngnb::{
    citation::{FixedReference, PublicBaseUrl},
    record::LocalRecord,
};
use std::{ffi::OsString, io::Write, path::PathBuf};

#[derive(Debug, PartialEq, Eq)]
pub struct Command {
    url: PublicBaseUrl,
    reference: FixedReference,
    ca: Option<PathBuf>,
}

pub fn parse(args: &[OsString]) -> Result<Command, AppError> {
    let usage = || AppError::Usage("document open に公開基底URLと完全固定参照を指定してください");
    let mut values = args.chunks_exact(2);
    if !values.remainder().is_empty() {
        return Err(usage());
    }
    let (mut url, mut reference, mut ca) = (None, None, None);
    for pair in &mut values {
        let value = &pair[1];
        match pair[0].to_str() {
            Some("--url") if url.is_none() => {
                url = Some(
                    value
                        .to_str()
                        .and_then(PublicBaseUrl::parse)
                        .ok_or_else(usage)?,
                );
            }
            Some("--reference") if reference.is_none() => {
                reference = Some(
                    value
                        .to_str()
                        .and_then(FixedReference::parse)
                        .ok_or_else(usage)?,
                );
            }
            Some("--ca-file") if ca.is_none() && !value.is_empty() => {
                ca = Some(PathBuf::from(value));
            }
            _ => return Err(usage()),
        }
    }
    Ok(Command {
        url: url.ok_or_else(usage)?,
        reference: reference.ok_or_else(usage)?,
        ca,
    })
}

pub fn run(command: Command, output: &mut impl Write) -> Result<(), AppError> {
    let unavailable = || AppError::Http("このリレーでは参照できません");
    let (knowledge, genesis, revision) = command.reference.ids();
    let client = Client::new(command.url, command.ca.as_deref())
        .map_err(|_| AppError::Http("リレーのHTTPS接続を確認できません"))?;
    let response = client
        .get_fixed_record(genesis, revision)
        .map_err(|_| AppError::Http("リレーからの応答を確認できません"))?;
    match response.status {
        200 => (),
        404 => return Err(unavailable()),
        _ => return Err(AppError::Http("リレーから取得できませんでした")),
    }
    let record = LocalRecord::check(&response.body, Some(revision)).map_err(|_| unavailable())?;
    let references = record.revision_references().map_err(|_| unavailable())?;
    if (references.knowledge_id, references.genesis_record_id) != (knowledge, genesis) {
        return Err(unavailable());
    }
    output
        .write_all(record.bytes())
        .and_then(|()| output.flush())
        .map_err(AppError::Output)
}
