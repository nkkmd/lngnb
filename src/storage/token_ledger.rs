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

    /// 許可範囲を引き継いで別のBearerへ置き換える。未知・失効済みならNone。
    pub fn reissue_submission_token(
        &mut self,
        previous: [u8; 32],
        expires_at: Option<u64>,
    ) -> Result<Option<(Zeroizing<String>, [u8; 32])>> {
        if self.failed {
            return Err(StorageError::UnresolvedFailure);
        }
        let (bearer, verifier) =
            submission_token::issue().map_err(|_| StorageError::RandomUnavailable)?;
        let result = (|| -> rusqlite::Result<bool> {
            let tx = self.store.conn.transaction()?;
            let changed = tx.execute(
                "UPDATE submission_tokens SET revoked=1 WHERE verifier=?1 AND revoked=0",
                [previous],
            )?;
            if changed == 0 {
                return Ok(false);
            }
            tx.execute(
                "INSERT INTO submission_tokens(verifier,expires_at,scoped)
                 SELECT ?1,?2,scoped FROM submission_tokens WHERE verifier=?3",
                params![verifier, expires_at.map(u64::to_be_bytes), previous],
            )?;
            tx.execute(
                "INSERT INTO submission_token_scope(verifier,knowledge)
                 SELECT ?1,knowledge FROM submission_token_scope WHERE verifier=?2",
                params![verifier, previous],
            )?;
            tx.commit()?;
            Ok(true)
        })();
        match result {
            Ok(reissued) => Ok(reissued.then_some((bearer, verifier))),
            Err(error) => {
                self.failed = true;
                Err(StorageError::from(error))
            }
        }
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

impl RecordWriter {
    /// 本文の読取り前に資格の有効性だけを確認して、頻度枠を計上できるようにする。
    pub(crate) fn authenticate_submission(
        &self,
        bearer: &str,
    ) -> Result<std::result::Result<[u8; 32], Denial>> {
        let now = u64::try_from(blobs::unix_now()?).map_err(|_| StorageError::Corrupt)?;
        authorize_in(&self.store.conn, bearer, now, None, false)
    }

    /// 同じ排他を保持するwriterで投稿資格と頻度計上用の照合値を得る。
    pub(crate) fn authorize_submission(
        &self,
        bearer: &str,
        target: Option<Id>,
    ) -> Result<std::result::Result<[u8; 32], Denial>> {
        let now = u64::try_from(blobs::unix_now()?).map_err(|_| StorageError::Corrupt)?;
        authorize_in(
            &self.store.conn,
            bearer,
            now,
            target.map(|id| id.bytes),
            true,
        )
    }
}

/// 受付時の台帳で資格と対象を照合する。
fn authorize_in(
    conn: &Connection,
    bearer: &str,
    now: u64,
    target: Option<[u8; 32]>,
    enforce_scope: bool,
) -> Result<std::result::Result<[u8; 32], Denial>> {
    submission_token::authorize_with_key(bearer, now, target, |key| {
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
                        knowledge: (enforce_scope && scoped)
                            .then(|| target.filter(|_| matches).into_iter().collect()),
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
        authorize_in(&self.conn, bearer, now, target, true).map(|result| result.map(|_| ()))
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
    fn reissue_preserves_scope_and_revokes_previous_token_across_reopen() {
        let t = Temp::new();
        let mut w = t.store().begin().unwrap();
        let k = [1; 32];
        let (previous, previous_key) = w.issue_submission_token(Some(5), Some(&[k])).unwrap();
        let (next, next_key) = w
            .reissue_submission_token(previous_key, Some(20))
            .unwrap()
            .unwrap();
        assert_ne!(previous_key, next_key);
        assert!(
            w.reissue_submission_token(previous_key, None)
                .unwrap()
                .is_none()
        );
        assert!(w.reissue_submission_token([0; 32], None).unwrap().is_none());
        w.finish().unwrap();

        let s = RecordStore::open(&t.data(), Limits::default()).unwrap();
        for (token, now, target, expected) in [
            (&previous, 1, Some(k), Err(Denial::Unauthorized)),
            (&next, 5, Some(k), Ok(())),
            (&next, 5, Some([2; 32]), Err(Denial::Forbidden)),
            (&next, 5, None, Err(Denial::Forbidden)),
            (&next, 20, Some(k), Err(Denial::Unauthorized)),
        ] {
            assert_eq!(
                s.authorize_submission_token(token, now, target).unwrap(),
                expected
            );
        }
    }

    #[test]
    fn failed_scope_copy_rolls_back_reissue_and_revocation() {
        let t = Temp::new();
        let mut w = t.store().begin().unwrap();
        let k = [1; 32];
        let (previous, key) = w.issue_submission_token(None, Some(&[k])).unwrap();
        w.store
            .conn
            .execute_batch(
                "CREATE TEMP TRIGGER refuse BEFORE INSERT ON submission_token_scope
                BEGIN SELECT RAISE(ABORT,'test refusal'); END;",
            )
            .unwrap();
        let before = logical_snapshot(&w.store.conn);
        assert!(w.reissue_submission_token(key, None).is_err());
        assert_eq!(logical_snapshot(&w.store.conn), before);
        assert_eq!(
            w.store
                .authorize_submission_token(&previous, 1, Some(k))
                .unwrap(),
            Ok(())
        );
        assert!(w.finish().is_err());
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
