//! Storage of groups and their change logs.
//!
//! The current state of a group is kept separately from its log, so that
//! loading a group does not need to read its history. Both are written in one
//! transaction.

use super::Database;
use signal_proto::Message;
use signal_proto::signal::{Group, GroupChange};

/// A change of a group, with the state it produced.
#[derive(Debug, Clone, PartialEq)]
pub struct GroupChangeRecord {
    /// Version that the change produced.
    pub version: u32,
    /// The signed change.
    pub change: GroupChange,
    /// The group after the change.
    pub state: Group,
}

impl Database {
    /// Stores a new group with ID `id` and its initial change. Returns false if
    /// a group with that ID already exists.
    pub async fn create_group(
        &self,
        id: &[u8],
        group: &Group,
        change: &GroupChange,
    ) -> anyhow::Result<bool> {
        let mut tx = self.begin_write().await?;
        let state = group.encode_to_vec();
        let created =
            sqlx::query("INSERT OR IGNORE INTO groups (id, version, state) VALUES (?, ?, ?)")
                .bind(id)
                .bind(group.version)
                .bind(&state)
                .execute(&mut *tx)
                .await?
                .rows_affected()
                > 0;
        if !created {
            return Ok(false);
        }
        insert_change(&mut tx, id, group.version, change, &state).await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Loads the current state of a group.
    pub async fn group(&self, id: &[u8]) -> anyhow::Result<Option<Group>> {
        let state: Option<Vec<u8>> = sqlx::query_scalar("SELECT state FROM groups WHERE id = ?")
            .bind(id)
            .fetch_optional(self.pool())
            .await?;
        Ok(state
            .map(|state| Group::decode(state.as_slice()))
            .transpose()?)
    }

    /// Replaces a group at version `previous` with `group` and appends
    /// `change` to its log. Returns false if the group is no longer at
    /// `previous`, because another change was stored in the meantime.
    pub async fn update_group(
        &self,
        id: &[u8],
        previous: u32,
        group: &Group,
        change: &GroupChange,
    ) -> anyhow::Result<bool> {
        let mut tx = self.begin_write().await?;
        let state = group.encode_to_vec();
        let updated =
            sqlx::query("UPDATE groups SET version = ?, state = ? WHERE id = ? AND version = ?")
                .bind(group.version)
                .bind(&state)
                .bind(id)
                .bind(previous)
                .execute(&mut *tx)
                .await?
                .rows_affected()
                > 0;
        if !updated {
            return Ok(false);
        }
        insert_change(&mut tx, id, group.version, change, &state).await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Loads the changes that produced the versions from `from` up to but
    /// excluding `to`, in order.
    pub async fn group_changes(
        &self,
        id: &[u8],
        from: u32,
        to: u32,
    ) -> anyhow::Result<Vec<GroupChangeRecord>> {
        let rows: Vec<(u32, Vec<u8>, Vec<u8>)> = sqlx::query_as(
            "SELECT version, change, state FROM group_changes
             WHERE group_id = ? AND version >= ? AND version < ? ORDER BY version",
        )
        .bind(id)
        .bind(from)
        .bind(to)
        .fetch_all(self.pool())
        .await?;
        rows.into_iter()
            .map(|(version, change, state)| {
                Ok(GroupChangeRecord {
                    version,
                    change: GroupChange::decode(change.as_slice())?,
                    state: Group::decode(state.as_slice())?,
                })
            })
            .collect()
    }
}

async fn insert_change(
    tx: &mut sqlx::Transaction<'static, sqlx::Sqlite>,
    id: &[u8],
    version: u32,
    change: &GroupChange,
    state: &[u8],
) -> anyhow::Result<()> {
    sqlx::query("INSERT INTO group_changes (group_id, version, change, state) VALUES (?, ?, ?, ?)")
        .bind(id)
        .bind(version)
        .bind(change.encode_to_vec())
        .bind(state)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn group(version: u32) -> Group {
        Group {
            version,
            title: vec![version as u8],
            ..Default::default()
        }
    }

    fn change(version: u32) -> GroupChange {
        GroupChange {
            actions: vec![version as u8],
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn group_lifecycle() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path()).await.unwrap();
        let id = [1u8; 32];
        assert_eq!(db.group(&id).await.unwrap(), None);
        assert!(db.create_group(&id, &group(0), &change(0)).await.unwrap());
        assert!(!db.create_group(&id, &group(0), &change(0)).await.unwrap());
        assert_eq!(db.group(&id).await.unwrap(), Some(group(0)));

        assert!(
            db.update_group(&id, 0, &group(1), &change(1))
                .await
                .unwrap()
        );
        // A second change based on version 0 loses.
        assert!(
            !db.update_group(&id, 0, &group(1), &change(1))
                .await
                .unwrap()
        );
        assert!(
            db.update_group(&id, 1, &group(2), &change(2))
                .await
                .unwrap()
        );
        assert_eq!(db.group(&id).await.unwrap(), Some(group(2)));

        let records = db.group_changes(&id, 1, 3).await.unwrap();
        let versions: Vec<u32> = records.iter().map(|r| r.version).collect();
        assert_eq!(versions, [1, 2]);
        assert_eq!(records[0].change, change(1));
        assert_eq!(records[1].state, group(2));
        assert_eq!(db.group_changes(&id, 0, 10).await.unwrap().len(), 3);
        assert!(
            db.group_changes(&[2u8; 32], 0, 10)
                .await
                .unwrap()
                .is_empty()
        );
    }
}
