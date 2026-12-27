//! Running a browser sign-in, and following the account until it can pay for
//! something.

use super::super::contract::Account;
use super::super::model::{AccountJob, AfterAccount, AfterSignIn, SignInStage};
use super::*;

/// How often to look whether a plan has arrived.
const PLAN_INTERVAL: Duration = Duration::from_secs(5);

impl AllotoApp {
    pub(super) fn start_sign_in(&mut self, cx: &mut Context<Self>) {
        let Some((round, api)) = self.session.begin_sign_in() else {
            return;
        };
        let start = cx.background_spawn(async move { api.start() });
        cx.spawn(async move |this, cx| {
            let started = start.await;
            let Ok(Some(wait)) = this.update(cx, |this, cx| {
                let wait = this.session.sign_in_started(round, started);
                if wait.is_some() {
                    this.open_sign_in_page(cx);
                }
                cx.notify();
                wait
            }) else {
                return;
            };
            let Ok(answer) = this.update(cx, |_, cx| cx.background_spawn(async move { wait() }))
            else {
                return;
            };
            let answer = answer.await;
            let _ = this.update(cx, |this, cx| {
                match this.session.finish_sign_in(round, answer) {
                    AfterSignIn::Nothing => {}
                    AfterSignIn::Revoke(revoke) => {
                        cx.background_spawn(async move { revoke() }).detach();
                    }
                    AfterSignIn::Save(job) => this.run_key_job(job, cx),
                    AfterSignIn::CheckKey => this.start_key_continue(cx),
                }
                // The browser is in front of the window now.
                cx.activate(true);
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    pub(super) fn open_sign_in_page(&self, cx: &mut Context<Self>) {
        if let Some(address) = self.session.sign_in_address() {
            cx.open_url(address);
        }
    }

    pub(super) fn check_account(&mut self, cx: &mut Context<Self>) {
        if let Some(job) = self.session.begin_account_check() {
            self.run_account_check(job, cx);
        }
    }

    fn run_account_check(&mut self, job: AccountJob, cx: &mut Context<Self>) {
        let AccountJob { round, run } = job;
        let task = cx.background_spawn(async move { run() });
        cx.spawn(async move |this, cx| {
            let answer = task.await;
            let _ = this.update(cx, |this, cx| this.account_checked(round, answer, cx));
        })
        .detach();
    }

    fn account_checked(
        &mut self,
        round: u64,
        answer: Result<Account, super::super::contract::SignInProblem>,
        cx: &mut Context<Self>,
    ) {
        match self.session.account_checked(round, answer) {
            AfterAccount::Nothing => {}
            AfterAccount::CheckKey => self.start_key_continue(cx),
        }
        self.follow_plan(cx);
        cx.notify();
    }

    fn waits_for_plan(&self) -> bool {
        self.session.state.screen == Screen::Key
            && self.session.sign_in_stage() == SignInStage::NoPlan
    }

    /// Look for a plan every few seconds while the page asks for one.
    pub(super) fn follow_plan(&mut self, cx: &mut Context<Self>) {
        if self.following_plan || !self.waits_for_plan() {
            return;
        }
        self.following_plan = true;
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor().timer(PLAN_INTERVAL).await;
                let Ok(Some(job)) = this.update(cx, |this, _| {
                    let job = this
                        .waits_for_plan()
                        .then(|| this.session.begin_account_check())
                        .flatten();
                    this.following_plan = job.is_some();
                    job
                }) else {
                    return;
                };
                let AccountJob { round, run } = job;
                let Ok(answer) = this.update(cx, |_, cx| cx.background_spawn(async move { run() }))
                else {
                    return;
                };
                let answer = answer.await;
                if this
                    .update(cx, |this, cx| this.account_checked(round, answer, cx))
                    .is_err()
                {
                    return;
                }
            }
        })
        .detach();
    }

    /// The person came back to the window, maybe from paying.
    pub(super) fn window_returned(&mut self, cx: &mut Context<Self>) {
        self.session.settle_apps();
        self.session.allow_cleanup_retry();
        self.retire_previous_logins(cx);
        self.sync_earlier_chats(cx);
        if self.waits_for_plan() {
            self.check_account(cx);
        }
        if self.session.state.screen == Screen::Clients && self.session.no_apps() {
            self.session.rescan();
        }
        self.retry_connection(cx);
        cx.notify();
    }

    /// Try the key again after the service could not be reached.
    pub(super) fn retry_connection(&mut self, cx: &mut Context<Self>) {
        if self.session.can_retry_connection()
            && let Some(job) = self.session.begin_key_test()
        {
            self.run_key_check(job, KeyCheck::Startup, cx);
        }
    }

    pub(super) fn retire_previous_logins(&mut self, cx: &mut Context<Self>) {
        let job = self.session.retire_previous_logins();
        self.schedule_cleanup(cx);
        let Some(run) = job else {
            return;
        };
        let task = cx.background_spawn(async move { run() });
        cx.spawn(async move |this, cx| {
            let result = task.await;
            let _ = this.update(cx, |this, cx| {
                if this.session.cleanup_completed(result) {
                    // Persist successful removals, including a partial batch.
                    this.retire_previous_logins(cx);
                } else {
                    this.schedule_cleanup(cx);
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn schedule_cleanup(&mut self, cx: &mut Context<Self>) {
        if !self.session.previous_login_active() {
            self.cleanup_delay = 5;
            return;
        }
        if self.cleanup_timer {
            return;
        }
        self.cleanup_timer = true;
        let delay = Duration::from_secs(self.cleanup_delay);
        self.cleanup_delay = (self.cleanup_delay * 2).min(60);
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(delay).await;
            let Ok(read) = this.update(cx, |this, cx| {
                if !this.session.cleanup_unreadable() {
                    return None;
                }
                this.session
                    .read_cleanup()
                    .map(|load| cx.background_spawn(async move { load() }))
            }) else {
                return;
            };
            let loaded = match read {
                Some(task) => Some(task.await),
                None => None,
            };
            let _ = this.update(cx, |this, cx| {
                this.cleanup_timer = false;
                if let Some(read) = loaded {
                    this.session.cleanup_loaded(read);
                    this.to_write.extend(this.session.resume_pending_writes());
                }
                if !this.session.previous_login_active() {
                    return;
                }
                this.session.allow_cleanup_retry();
                this.retry_connection(cx);
                this.retire_previous_logins(cx);
                cx.notify();
            });
        })
        .detach();
    }

    /// Restore has succeeded or the customer has explicitly chosen to leave.
    pub(super) fn sign_out(&mut self, restored: bool, cx: &mut Context<Self>) {
        if let Some(job) = self.session.sign_out(restored) {
            self.run_key_job(job, cx);
        } else {
            self.retire_previous_logins(cx);
        }
        cx.notify();
    }

    pub(super) fn open_support(&self, about: Option<&str>, cx: &mut Context<Self>) {
        cx.open_url(&self.session.support_address(about));
    }
}
