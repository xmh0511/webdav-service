use dav_server::davpath::DavPath;
use dav_server::ls::{DavLock, DavLockSystem, LsFuture};
use dav_server::memls::MemLs;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::sync::Mutex;
use xmltree::Element;

#[derive(Debug, Clone)]
pub struct ExpiringLocks {
    state: Arc<Mutex<State>>,
}

#[derive(Debug)]
struct State {
    inner: Box<MemLs>,
    locks: Vec<DavLock>,
}

impl ExpiringLocks {
    pub fn new() -> Box<Self> {
        Box::new(Self {
            state: Arc::new(Mutex::new(State {
                inner: MemLs::new(),
                locks: Vec::new(),
            })),
        })
    }
}

impl State {
    async fn expire(&mut self) {
        let now = SystemTime::now();
        let mut index = 0;
        while index < self.locks.len() {
            if self.locks[index].timeout_at.is_some_and(|end| end <= now) {
                let lock = self.locks.remove(index);
                if self.inner.unlock(&lock.path, &lock.token).await.is_err() {
                    log::error!("failed to remove expired WebDAV lock");
                }
            } else {
                index += 1;
            }
        }
    }
}

fn covers(parent: &DavPath, child: &DavPath) -> bool {
    let parent = parent.as_bytes();
    let child = child.as_bytes();
    let parent = parent.strip_suffix(b"/").unwrap_or(parent);
    child == parent || (child.starts_with(parent) && child.get(parent.len()) == Some(&b'/'))
}

impl DavLockSystem for ExpiringLocks {
    fn lock(
        &self,
        path: &DavPath,
        principal: Option<&str>,
        owner: Option<&Element>,
        timeout: Option<Duration>,
        shared: bool,
        deep: bool,
    ) -> LsFuture<'_, Result<DavLock, DavLock>> {
        let path = path.clone();
        let principal = principal.map(str::to_owned);
        let owner = owner.cloned();
        Box::pin(async move {
            let mut state = self.state.lock().await;
            state.expire().await;
            let result = state
                .inner
                .lock(
                    &path,
                    principal.as_deref(),
                    owner.as_ref(),
                    timeout,
                    shared,
                    deep,
                )
                .await;
            if let Ok(lock) = &result {
                state.locks.push(lock.clone());
            }
            result
        })
    }

    fn unlock(&self, path: &DavPath, token: &str) -> LsFuture<'_, Result<(), ()>> {
        let path = path.clone();
        let token = token.to_owned();
        Box::pin(async move {
            let mut state = self.state.lock().await;
            state.expire().await;
            let result = state.inner.unlock(&path, &token).await;
            if result.is_ok() {
                state.locks.retain(|lock| lock.token != token);
            }
            result
        })
    }

    fn refresh(
        &self,
        path: &DavPath,
        token: &str,
        timeout: Option<Duration>,
    ) -> LsFuture<'_, Result<DavLock, ()>> {
        let path = path.clone();
        let token = token.to_owned();
        Box::pin(async move {
            let mut state = self.state.lock().await;
            state.expire().await;
            let result = state.inner.refresh(&path, &token, timeout).await;
            if let (Ok(updated), Some(lock)) = (
                &result,
                state.locks.iter_mut().find(|lock| lock.token == token),
            ) {
                *lock = updated.clone();
            }
            result
        })
    }

    fn check(
        &self,
        path: &DavPath,
        principal: Option<&str>,
        ignore_principal: bool,
        deep: bool,
        submitted_tokens: &[String],
    ) -> LsFuture<'_, Result<(), DavLock>> {
        let path = path.clone();
        let principal = principal.map(str::to_owned);
        let submitted_tokens = submitted_tokens.to_vec();
        Box::pin(async move {
            let mut state = self.state.lock().await;
            state.expire().await;
            state
                .inner
                .check(
                    &path,
                    principal.as_deref(),
                    ignore_principal,
                    deep,
                    &submitted_tokens,
                )
                .await
        })
    }

    fn discover(&self, path: &DavPath) -> LsFuture<'_, Vec<DavLock>> {
        let path = path.clone();
        Box::pin(async move {
            let mut state = self.state.lock().await;
            state.expire().await;
            state.inner.discover(&path).await
        })
    }

    fn delete(&self, path: &DavPath) -> LsFuture<'_, Result<(), ()>> {
        let path = path.clone();
        Box::pin(async move {
            let mut state = self.state.lock().await;
            state.expire().await;
            let result = state.inner.delete(&path).await;
            if result.is_ok() {
                state.locks.retain(|lock| !covers(&path, &lock.path));
            }
            result
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[actix_web::test]
    async fn expired_locks_no_longer_block_other_clients() {
        let locks = ExpiringLocks::new();
        let path = DavPath::new("/file").unwrap();
        locks
            .lock(&path, None, None, Some(Duration::ZERO), false, false)
            .await
            .unwrap();
        assert!(
            locks
                .lock(&path, None, None, None, false, false)
                .await
                .is_ok()
        );
    }

    #[actix_web::test]
    async fn refreshed_lock_expiration_is_enforced() {
        let locks = ExpiringLocks::new();
        let path = DavPath::new("/file").unwrap();
        let lock = locks
            .lock(&path, None, None, None, false, false)
            .await
            .unwrap();
        locks
            .refresh(&path, &lock.token, Some(Duration::ZERO))
            .await
            .unwrap();
        assert!(locks.check(&path, None, false, false, &[]).await.is_ok());
    }

    #[actix_web::test]
    async fn active_locks_require_a_valid_token_and_are_shared_across_clones() {
        let locks = ExpiringLocks::new();
        let clone = locks.clone();
        let path = DavPath::new("/file").unwrap();
        let lock = locks
            .lock(&path, None, None, None, false, false)
            .await
            .unwrap();
        assert!(clone.check(&path, None, false, false, &[]).await.is_err());
        assert!(
            clone
                .check(&path, None, false, false, &["invalid".to_owned()])
                .await
                .is_err()
        );
        assert!(
            clone
                .check(&path, None, false, false, std::slice::from_ref(&lock.token))
                .await
                .is_ok()
        );
        clone.unlock(&path, &lock.token).await.unwrap();
        assert!(locks.check(&path, None, false, false, &[]).await.is_ok());
    }

    #[actix_web::test]
    async fn lock_preserves_owner() {
        let locks = ExpiringLocks::new();
        let path = DavPath::new("/file").unwrap();
        let owner = Element::new("owner");
        let lock = locks
            .lock(&path, None, Some(&owner), None, false, false)
            .await
            .unwrap();
        assert_eq!(lock.owner.as_deref(), Some(&owner));
    }
}
