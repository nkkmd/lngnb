//! Restricted投稿の照合台帳。Bearerは発行トランザクションの確定後だけ返す。
use super::*;
use crate::submission_token::{self, Denial, Policy};
use zeroize::Zeroizing;

impl RecordWriter {
    /// 第2戻り値は失効操作で指定する照合値。
    pub fn issue_submission_token(
        &mut self,
        expires_at: Option<u64>,
        knowledge: Option<&[[u8; 32]]>,
    ) -> Result<(Zeroizing<String>, [u8; 32])> {
        if self.failed {
            return Err(StorageError::UnresolvedFailure);
        }
        let (bearer, verifier) =
            submission_token::issue().map_err(|_| StorageError::RandomUnavailable)?;
        let result = (|| {
            let tx = self.store.conn.transaction()?;
            tx.execute(
                "INSERT INTO submission_tokens(verifier,expires_at,scoped) VALUES(?1,?2,?3)",
                params![
                    verifier,
                    expires_at.map(u64::to_be_bytes),
                    knowledge.is_some()
                ],
            )?;
            if let Some(ids) = knowledge {
                let mut insert = tx.prepare(
                    "INSERT INTO submission_token_scope(verifier,knowledge) VALUES(?1,?2)
                     ON CONFLICT(verifier,knowledge) DO NOTHING",
                )?;
                for id in ids {
                    insert.execute(params![verifier, id])?;
                }
            }
            tx.commit()
        })();
        if let Err(error) = result {
            self.failed = true;
            return Err(error.into());
        }
        Ok((bearer, verifier))
    }

    /// 既に失効した場合と未知の照合値にはfalseを返す。
    pub fn revoke_submission_token(&mut self, verifier: [u8; 32]) -> Result<bool> {
        if self.failed {
            return Err(StorageError::UnresolvedFailure);
        }
        match self.store.conn.execute(
            "UPDATE submission_tokens SET revoked=1 WHERE verifier=?1 AND revoked=0",
            [verifier],
        ) {
            Ok(changed) => Ok(changed == 1),
            Err(error) => {
                self.failed = true;
                Err(error.into())
            }
        }
    }
}

/// 呼出側の受付トランザクションで資格と対象を照合する。
fn authorize_in(
    conn: &Connection,
    bearer: &str,
    now: u64,
    target: Option<[u8; 32]>,
) -> Result<std::result::Result<(), Denial>> {
    submission_token::authorize(bearer, now, target, |key| {
        Ok(conn
            .query_row(
                "SELECT revoked,expires_at,scoped,EXISTS(
                SELECT 1 FROM submission_token_scope WHERE verifier=?1 AND knowledge=?2)
             FROM submission_tokens WHERE verifier=?1",
                params![key, target],
                |row| {
                    let scoped: bool = row.get(2)?;
                    let matches: bool = row.get(3)?;
                    Ok(Policy {
                        revoked: row.get(0)?,
                        expires_at: row.get::<_, Option<[u8; 8]>>(1)?.map(u64::from_be_bytes),
                        knowledge: scoped.then(|| target.filter(|_| matches).into_iter().collect()),
                    })
                },
            )
            .optional()?)
    })
}

impl RecordStore {
    pub fn authorize_submission_token(
        &self,
        bearer: &str,
        now: u64,
        target: Option<[u8; 32]>,
    ) -> Result<std::result::Result<(), Denial>> {
        authorize_in(&self.conn, bearer, now, target)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::tests::{Temp, logical_snapshot};

    #[test]
    fn policy_and_revocation_survive_reopen() {
        let t = Temp::new();
        let mut w = t.store().begin().unwrap();
        let unrelated = |conn: &Connection| {
            logical_snapshot(conn)
                .into_iter()
                .filter(|(name, _)| name != "submission_tokens" && name != "submission_token_scope")
                .collect::<Vec<_>>()
        };
        let before = unrelated(&w.store.conn);
        let k = [1; 32];
        let (token, key) = w
            .issue_submission_token(Some(u64::MAX), Some(&[k, k]))
            .unwrap();
        let (empty, _) = w.issue_submission_token(None, Some(&[])).unwrap();
        let (any, _) = w.issue_submission_token(None, None).unwrap();
        assert_eq!(before, unrelated(&w.store.conn));
        w.finish().unwrap();
        let s = RecordStore::open(&t.data(), Limits::default()).unwrap();
        for (value, now, target, expected) in [
            (&token, 1, Some(k), Ok(())),
            (&token, u64::MAX, Some(k), Err(Denial::Unauthorized)),
            (&token, 1, Some([2; 32]), Err(Denial::Forbidden)),
            (&token, 1, None, Err(Denial::Forbidden)),
            (&empty, 1, Some(k), Err(Denial::Forbidden)),
            (&any, 1, None, Ok(())),
        ] {
            assert_eq!(
                s.authorize_submission_token(value, now, target).unwrap(),
                expected
            );
        }
        let mut w = s.begin().unwrap();
        let before = unrelated(&w.store.conn);
        assert!(w.revoke_submission_token(key).unwrap());
        assert!(!w.revoke_submission_token(key).unwrap());
        assert_eq!(before, unrelated(&w.store.conn));
        w.finish().unwrap();
        let s = RecordStore::open(&t.data(), Limits::default()).unwrap();
        assert_eq!(
            s.authorize_submission_token(&token, 1, Some(k)).unwrap(),
            Err(Denial::Unauthorized)
        );
        assert_eq!(s.authorize_submission_token(&any, 1, None).unwrap(), Ok(()));
    }

    #[test]
    fn failed_scope_insert_rolls_back_issuance() {
        let t = Temp::new();
        let mut w = t.store().begin().unwrap();
        w.store
            .conn
            .execute_batch(
                "CREATE TEMP TRIGGER refuse BEFORE INSERT ON submission_token_scope
            BEGIN SELECT RAISE(ABORT,'test refusal'); END;",
            )
            .unwrap();
        assert!(w.issue_submission_token(None, Some(&[[0; 32]])).is_err());
        let count: i64 = w
            .store
            .conn
            .query_row("SELECT count(*) FROM submission_tokens", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0);
        assert!(w.finish().is_err());
    }
}
