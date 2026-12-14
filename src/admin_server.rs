//! 前面の管理受理側と、明示された固定RecordのHTTP(S)待受け。
use lngnb::fixed_record_http::{
    DEFAULT_ACTIVE_LIMIT, DEFAULT_WAITING_LIMIT, FixedRecordHttpsListener,
    FixedRecordLoopbackListener, HttpIntake,
};
use lngnb::storage::{
    EvaluationLimits, Limits, LocalStartup, LocalStartupBudget, PUBLIC_GET_WINDOW,
    admin_transport::{ConfigError, Error as TransportError, Listener},
};
use std::{
    fmt,
    io::Write,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

/// この起動だけに適用する受理側予算。既定上限を超える設定は受けない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    timeout_ms: u64,
    max_new_records: u64,
    max_diagnostic_records: u64,
    startup_records_per_step: u64,
    startup_record_bytes_per_step: u64,
    startup_blob_bytes_per_step: u64,
    startup_blob_targets_per_step: u64,
    startup_record_edges_per_step: u64,
    startup_evaluation_records_per_step: u64,
    sql_inspection_callbacks: u64,
    sql_inspection_timeout_ms: u64,
    startup_inspection_timeout_ms: u64,
    startup_record_input_timeout_ms: u64,
    startup_blob_input_timeout_ms: u64,
    startup_evaluation_timeout_ms: u64,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            timeout_ms: 30_000,
            max_new_records: 10_000,
            max_diagnostic_records: 10_000,
            startup_records_per_step: 10_000,
            startup_record_bytes_per_step: 64 * 1024 * 1024,
            startup_blob_bytes_per_step: 64 * 1024 * 1024,
            startup_blob_targets_per_step: 10_000,
            startup_record_edges_per_step: 100_000,
            startup_evaluation_records_per_step: 32,
            sql_inspection_callbacks: 100_000,
            sql_inspection_timeout_ms: 60_000,
            startup_inspection_timeout_ms: 60_000,
            startup_record_input_timeout_ms: 60_000,
            startup_blob_input_timeout_ms: 60_000,
            startup_evaluation_timeout_ms: 60_000,
        }
    }
}
impl Config {
    pub fn saved_values(self) -> lngnb::storage::AdminConfig {
        lngnb::storage::AdminConfig {
            request_timeout_ms: self.timeout_ms,
            max_new_records: self.max_new_records,
            max_diagnostic_records: self.max_diagnostic_records,
            startup_records_per_step: self.startup_records_per_step,
        }
    }
    pub fn checked(timeout_ms: Option<u64>, max_new_records: Option<u64>) -> Option<Self> {
        let defaults = Self::default();
        let timeout_ms = timeout_ms.unwrap_or(defaults.timeout_ms);
        let max_new_records = max_new_records.unwrap_or(defaults.max_new_records);
        if timeout_ms == 0
            || timeout_ms > defaults.timeout_ms
            || max_new_records == 0
            || max_new_records > defaults.max_new_records
        {
            return None;
        }
        Some(Self {
            timeout_ms,
            max_new_records,
            max_diagnostic_records: defaults.max_diagnostic_records,
            startup_records_per_step: defaults.startup_records_per_step,
            startup_record_bytes_per_step: defaults.startup_record_bytes_per_step,
            startup_blob_bytes_per_step: defaults.startup_blob_bytes_per_step,
            startup_blob_targets_per_step: defaults.startup_blob_targets_per_step,
            startup_record_edges_per_step: defaults.startup_record_edges_per_step,
            startup_evaluation_records_per_step: defaults.startup_evaluation_records_per_step,
            sql_inspection_callbacks: defaults.sql_inspection_callbacks,
            sql_inspection_timeout_ms: defaults.sql_inspection_timeout_ms,
            startup_inspection_timeout_ms: defaults.startup_inspection_timeout_ms,
            startup_record_input_timeout_ms: defaults.startup_record_input_timeout_ms,
            startup_blob_input_timeout_ms: defaults.startup_blob_input_timeout_ms,
            startup_evaluation_timeout_ms: defaults.startup_evaluation_timeout_ms,
        })
    }
    pub fn with_diagnostic_records(mut self, value: Option<u64>) -> Option<Self> {
        let value = value.unwrap_or(self.max_diagnostic_records);
        if value == 0 || value > 10_000 {
            return None;
        }
        self.max_diagnostic_records = value;
        Some(self)
    }
    pub fn with_startup_records(mut self, value: Option<u64>) -> Option<Self> {
        let value = value.unwrap_or(self.startup_records_per_step);
        if value == 0 || value > 10_000 {
            return None;
        }
        self.startup_records_per_step = value;
        Some(self)
    }
    pub fn with_startup_record_bytes(mut self, value: Option<u64>) -> Option<Self> {
        let value = value.unwrap_or(self.startup_record_bytes_per_step);
        if value == 0 || value > 64 * 1024 * 1024 {
            return None;
        }
        self.startup_record_bytes_per_step = value;
        Some(self)
    }
    pub fn with_startup_blob_bytes(mut self, value: Option<u64>) -> Option<Self> {
        let value = value.unwrap_or(self.startup_blob_bytes_per_step);
        if value == 0 || value > 64 * 1024 * 1024 {
            return None;
        }
        self.startup_blob_bytes_per_step = value;
        Some(self)
    }
    pub fn with_startup_blob_targets(mut self, value: Option<u64>) -> Option<Self> {
        let value = value.unwrap_or(self.startup_blob_targets_per_step);
        if value == 0 || value > 10_000 {
            return None;
        }
        self.startup_blob_targets_per_step = value;
        Some(self)
    }
    pub fn with_startup_record_edges(mut self, value: Option<u64>) -> Option<Self> {
        let value = value.unwrap_or(self.startup_record_edges_per_step);
        if value == 0 || value > 100_000 {
            return None;
        }
        self.startup_record_edges_per_step = value;
        Some(self)
    }
    pub fn with_startup_evaluation_records(mut self, value: Option<u64>) -> Option<Self> {
        let value = value.unwrap_or(self.startup_evaluation_records_per_step);
        if value == 0 || value > 32 {
            return None;
        }
        self.startup_evaluation_records_per_step = value;
        Some(self)
    }
    pub fn with_sql_inspection_callbacks(mut self, value: Option<u64>) -> Option<Self> {
        let value = value.unwrap_or(self.sql_inspection_callbacks);
        if value == 0 || value > 100_000 {
            return None;
        }
        self.sql_inspection_callbacks = value;
        Some(self)
    }
    pub fn with_sql_inspection_timeout(mut self, value: Option<u64>) -> Option<Self> {
        let value = value.unwrap_or(self.sql_inspection_timeout_ms);
        if value == 0 || value > 60_000 {
            return None;
        }
        self.sql_inspection_timeout_ms = value;
        Some(self)
    }
    pub fn with_startup_inspection_timeout(mut self, value: Option<u64>) -> Option<Self> {
        let value = value.unwrap_or(self.startup_inspection_timeout_ms);
        if value == 0 || value > 60_000 {
            return None;
        }
        self.startup_inspection_timeout_ms = value;
        Some(self)
    }
    pub fn with_startup_record_input_timeout(mut self, value: Option<u64>) -> Option<Self> {
        let value = value.unwrap_or(self.startup_record_input_timeout_ms);
        if value == 0 || value > 60_000 {
            return None;
        }
        self.startup_record_input_timeout_ms = value;
        Some(self)
    }
    pub fn with_startup_blob_input_timeout(mut self, value: Option<u64>) -> Option<Self> {
        let value = value.unwrap_or(self.startup_blob_input_timeout_ms);
        if value == 0 || value > 60_000 {
            return None;
        }
        self.startup_blob_input_timeout_ms = value;
        Some(self)
    }
    pub fn with_startup_evaluation_timeout(mut self, value: Option<u64>) -> Option<Self> {
        let value = value.unwrap_or(self.startup_evaluation_timeout_ms);
        if value == 0 || value > 60_000 {
            return None;
        }
        self.startup_evaluation_timeout_ms = value;
        Some(self)
    }
    fn startup_budget(self) -> LocalStartupBudget {
        let mut budget = LocalStartupBudget::default();
        budget.inspection.elapsed = Duration::from_millis(self.startup_inspection_timeout_ms);
        budget.inspection.records = self.startup_records_per_step;
        budget.records.records = self.startup_records_per_step;
        budget.records.elapsed = Duration::from_millis(self.startup_record_input_timeout_ms);
        budget.inspection.bytes = self.startup_record_bytes_per_step;
        budget.records.bytes = self.startup_record_bytes_per_step;
        budget.inspection.blob_bytes = self.startup_blob_bytes_per_step;
        budget.blobs.bytes = self.startup_blob_bytes_per_step;
        budget.inspection.blob_files = self.startup_blob_targets_per_step;
        budget.blobs.targets = self.startup_blob_targets_per_step;
        budget.blobs.elapsed = Duration::from_millis(self.startup_blob_input_timeout_ms);
        budget.records.edges = self.startup_record_edges_per_step;
        budget.evaluation.nodes = self.startup_evaluation_records_per_step;
        budget.evaluation_elapsed = Some(Duration::from_millis(self.startup_evaluation_timeout_ms));
        budget
    }
}

/// 省略と明示的な既定値指定を区別し、自動保存しない。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Overrides {
    pub dev_http_listen: Option<std::net::SocketAddr>,
    pub http_queue: Option<usize>,
    pub http_concurrency: Option<usize>,
    pub get_per_second: Option<u16>,
    pub get_per_source_per_second: Option<u16>,
    pub timeout_ms: Option<u64>,
    pub max_new_records: Option<u64>,
    pub max_diagnostic_records: Option<u64>,
    pub startup_records_per_step: Option<u64>,
    pub startup_record_bytes_per_step: Option<u64>,
    pub startup_blob_bytes_per_step: Option<u64>,
    pub startup_blob_targets_per_step: Option<u64>,
    pub startup_record_edges_per_step: Option<u64>,
    pub startup_evaluation_records_per_step: Option<u64>,
    pub sql_inspection_callbacks: Option<u64>,
    pub sql_inspection_timeout_ms: Option<u64>,
    pub startup_inspection_timeout_ms: Option<u64>,
    pub startup_record_input_timeout_ms: Option<u64>,
    pub startup_blob_input_timeout_ms: Option<u64>,
    pub startup_evaluation_timeout_ms: Option<u64>,
}
impl Overrides {
    // 設定読込み前から同じ接続/排他/保存sessionへ渡す。writer取得時に戻さない。
    fn storage_limits(self) -> Limits {
        let mut limits = Limits::default();
        limits.get_per_second = self.get_per_second.unwrap_or(limits.get_per_second);
        limits.get_per_source_per_second = self
            .get_per_source_per_second
            .unwrap_or(limits.get_per_source_per_second);
        limits.sql_inspection.callbacks = self
            .sql_inspection_callbacks
            .unwrap_or(limits.sql_inspection.callbacks);
        limits.sql_inspection.elapsed = self
            .sql_inspection_timeout_ms
            .map(Duration::from_millis)
            .unwrap_or(limits.sql_inspection.elapsed);
        limits
    }
    pub fn resolve(self, saved: Option<lngnb::storage::AdminConfig>) -> Option<Config> {
        if saved.is_some_and(|c| !c.is_valid()) {
            return None;
        }
        Config::checked(
            self.timeout_ms.or(saved.map(|c| c.request_timeout_ms)),
            self.max_new_records.or(saved.map(|c| c.max_new_records)),
        )?
        .with_diagnostic_records(
            self.max_diagnostic_records
                .or(saved.map(|c| c.max_diagnostic_records)),
        )?
        .with_startup_records(
            self.startup_records_per_step
                .or(saved.map(|c| c.startup_records_per_step)),
        )?
        .with_startup_record_bytes(self.startup_record_bytes_per_step)?
        .with_startup_blob_bytes(self.startup_blob_bytes_per_step)?
        .with_startup_blob_targets(self.startup_blob_targets_per_step)?
        .with_startup_record_edges(self.startup_record_edges_per_step)?
        .with_startup_evaluation_records(self.startup_evaluation_records_per_step)?
        .with_sql_inspection_callbacks(self.sql_inspection_callbacks)?
        .with_sql_inspection_timeout(self.sql_inspection_timeout_ms)?
        .with_startup_inspection_timeout(self.startup_inspection_timeout_ms)?
        .with_startup_record_input_timeout(self.startup_record_input_timeout_ms)?
        .with_startup_blob_input_timeout(self.startup_blob_input_timeout_ms)?
        .with_startup_evaluation_timeout(self.startup_evaluation_timeout_ms)
    }
}

#[derive(Debug)]
pub enum Error {
    Signal,
    Unconfirmed,
    StoppedOutput,
    ConfigResponseLost,
}
impl Error {
    pub fn exit_code(&self) -> u8 {
        if matches!(self, Self::Unconfirmed | Self::ConfigResponseLost) {
            3
        } else {
            1
        }
    }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ConfigResponseLost => "設定の保存・次操作への適用後、応答に失敗したため保全停止しました。領域と残存socketを保全し、再送せず確認してください。正常停止・復旧完了とは扱いません。",
            Self::Signal => "終了signalの設定に失敗しました。受理側を起動していません。",
            Self::Unconfirmed => "管理受理側の正常終了を確認できません。保存済み・未確定の可能性があります。領域と残っているsocketを保全し、再送・再初期化・socket削除を繰り返さず確認してください。正常停止・復旧完了とは扱いません。",
            Self::StoppedOutput => "管理受理側の受付停止・ローカル保存sessionの正常終了後、結果出力に失敗しました。公開・復旧完了の判定ではありません。",
        })
    }
}
impl std::error::Error for Error {}
pub(crate) struct Signals {
    pub(crate) stop: Arc<AtomicBool>,
    ids: Vec<signal_hook::SigId>,
}
impl Signals {
    pub(crate) fn install() -> Result<Self, Error> {
        let mut signals = Self {
            stop: Arc::new(AtomicBool::new(false)),
            ids: Vec::new(),
        };
        for signal in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
            let id = signal_hook::flag::register(signal, Arc::clone(&signals.stop))
                .map_err(|_| Error::Signal)?;
            signals.ids.push(id);
        }
        Ok(signals)
    }
}
impl Drop for Signals {
    fn drop(&mut self) {
        for id in self.ids.drain(..) {
            signal_hook::low_level::unregister(id);
        }
    }
}
#[derive(Debug, PartialEq, Eq)]
pub struct HttpsOptions {
    pub blob_put_mode: Option<lngnb::fixed_record_http::BlobPutMode>,
    pub record_put: bool,
    pub address: SocketAddr,
    pub cert: PathBuf,
    pub key: PathBuf,
    pub host: Option<lngnb::fixed_record_http::HttpsHost>,
    pub public_base_url: Option<lngnb::citation::PublicBaseUrl>,
    pub cors_origins: lngnb::fixed_record_http::CorsOrigins,
    pub trusted_proxies: lngnb::fixed_record_http::TrustedProxySources,
}

pub fn run(
    path: &Path,
    config: Overrides,
    https: Option<HttpsOptions>,
    output: &mut impl Write,
) -> Result<(), Error> {
    let mut signals = Signals::install()?;
    let reload = Arc::new(AtomicBool::new(false));
    if https.is_some() {
        let id = signal_hook::flag::register(signal_hook::consts::SIGHUP, Arc::clone(&reload))
            .map_err(|_| Error::Signal)?;
        signals.ids.push(id);
    }
    serve(path, config, https.as_ref(), &signals.stop, &reload, output)
}

/// 保存領域の排他取得後に以前の受付が頻度枠から外れるまで待つ。
pub(crate) fn wait_for_public_get_window(locked_at: Instant) {
    std::thread::sleep(PUBLIC_GET_WINDOW.saturating_sub(locked_at.elapsed()));
}

fn serve(
    path: &Path,
    overrides: Overrides,
    https_options: Option<&HttpsOptions>,
    stop: &AtomicBool,
    reload: &AtomicBool,
    output: &mut impl Write,
) -> Result<(), Error> {
    let mut https = https_options
        .map(|options| {
            let config = lngnb::server_tls::load_server_config(&options.cert, &options.key)?;
            let mut listener =
                FixedRecordHttpsListener::bind(options.address, config, options.host.clone())?;
            listener.enable_interruptible_response_send();
            listener.set_cors_origins(options.cors_origins.clone());
            listener.set_public_base_url(options.public_base_url.clone());
            if let Some(mode) = options.blob_put_mode {
                if options.record_put {
                    listener.enable_submission_put(mode);
                } else {
                    listener.enable_blob_put(mode);
                }
            }
            Ok::<_, std::io::Error>(listener)
        })
        .transpose()
        .map_err(|_| Error::Unconfirmed)?;
    let mut http = overrides
        .dev_http_listen
        .map(|address| {
            let mut listener = FixedRecordLoopbackListener::bind(address)?;
            listener.enable_interruptible_response_send();
            Ok::<_, std::io::Error>(listener)
        })
        .transpose()
        .map_err(|_| Error::Unconfirmed)?;
    let (mut startup, saved) = LocalStartup::open_with_admin_config(
        path,
        overrides.storage_limits(),
        overrides.max_new_records,
    )
    .map_err(|_| Error::Unconfirmed)?;
    let locked_at = Instant::now();
    let config = overrides.resolve(saved).ok_or(Error::Unconfirmed)?;
    if startup.needs_review() {
        return Err(Error::Unconfirmed);
    }
    loop {
        if stop.load(Ordering::SeqCst) {
            return Err(Error::Unconfirmed);
        }
        if startup
            .step(EvaluationLimits::default(), config.startup_budget())
            .map_err(|_| Error::Unconfirmed)?
            .checks_complete()
        {
            break;
        }
    }
    if http.is_some() || https.is_some() {
        wait_for_public_get_window(locked_at);
        if stop.load(Ordering::SeqCst) {
            drop(https);
            drop(http);
            return startup.pause().map_err(|_| Error::Unconfirmed);
        }
    }
    let writer = startup.into_writer().map_err(|_| Error::Unconfirmed)?;
    let mut listener = Listener::bind_writer(
        writer,
        lngnb::cbor::MAX_RECORD,
        Duration::from_millis(config.timeout_ms),
    )
    .map_err(|_| Error::Unconfirmed)?;
    listener.enable_status().map_err(|_| Error::Unconfirmed)?;
    listener
        .enable_evaluation_with_record_limit(config.max_diagnostic_records)
        .map_err(|_| Error::Unconfirmed)?;
    listener
        .enable_configuration()
        .map_err(|_| Error::Unconfirmed)?;
    listener
        .enable_source_status()
        .map_err(|_| Error::Unconfirmed)?;
    listener.enable_backup().map_err(|_| Error::Unconfirmed)?;
    let ready = format!(
        "管理受理側のローカル起動検査を完了し、管理socketを開きました。公開・復旧完了の判定ではありません。\nrequest_timeout_ms: {}\nmax_new_records: {}\nmax_diagnostic_records: {}\nstartup_records_per_step: {}\nstartup_record_bytes_per_step: {}\nstartup_blob_bytes_per_step: {}\nstartup_blob_targets_per_step: {}\nstartup_record_edges_per_step: {}\nstartup_evaluation_records_per_step: {}\nsql_inspection_callbacks: {}\nsql_inspection_timeout_ms: {}\nstartup_inspection_timeout_ms: {}\nstartup_record_input_timeout_ms: {}\nstartup_blob_input_timeout_ms: {}\nstartup_evaluation_timeout_ms: {}\n起動引数・保存値・既定値の順で選んだ設定を適用しました。起動引数は保存していません。Record/Blobのbyte予算・Blob対象数・Record辺数・親評価件数・局所/物理検査・依存/本文評価入力・親評価のstep時間予算はこの起動だけの指定で、保存対象外です。SQL照合callback/時間予算は起動後の保存sessionにも適用し、保存対象外です。\n",
        config.timeout_ms,
        config.max_new_records,
        config.max_diagnostic_records,
        config.startup_records_per_step,
        config.startup_record_bytes_per_step,
        config.startup_blob_bytes_per_step,
        config.startup_blob_targets_per_step,
        config.startup_record_edges_per_step,
        config.startup_evaluation_records_per_step,
        config.sql_inspection_callbacks,
        config.sql_inspection_timeout_ms,
        config.startup_inspection_timeout_ms,
        config.startup_record_input_timeout_ms,
        config.startup_blob_input_timeout_ms,
        config.startup_evaluation_timeout_ms
    );
    output
        .write_all(ready.as_bytes())
        .and_then(|()| output.flush())
        .map_err(|_| Error::Unconfirmed)?;
    if let Some(http) = &http {
        let address = http.local_addr().map_err(|_| Error::Unconfirmed)?;
        writeln!(output, "開発用HTTP待受け http://{address}")
            .and_then(|()| output.flush())
            .map_err(|_| Error::Unconfirmed)?;
    }
    if let Some(https) = &https {
        let address = https.local_addr().map_err(|_| Error::Unconfirmed)?;
        writeln!(output, "HTTPS待受け https://{address}")
            .and_then(|()| output.flush())
            .map_err(|_| Error::Unconfirmed)?;
    }
    if let Some(base) = https_options.and_then(|options| options.public_base_url.as_ref()) {
        writeln!(output, "公開API基底 {}", base.api_base_url())
            .and_then(|()| output.flush())
            .map_err(|_| Error::Unconfirmed)?;
    }
    if let Some(options) = https_options.filter(|options| !options.trusted_proxies.is_empty()) {
        writeln!(
            output,
            "登録済みプロキシ接続元 {} 件",
            options.trusted_proxies.len()
        )
        .and_then(|()| output.flush())
        .map_err(|_| Error::Unconfirmed)?;
    }
    let mut intake = HttpIntake::new(
        overrides.http_concurrency.unwrap_or(DEFAULT_ACTIVE_LIMIT),
        overrides.http_queue.unwrap_or(DEFAULT_WAITING_LIMIT),
    );
    while !stop.load(Ordering::SeqCst) {
        listener
            .serve_status_if_pending()
            .map_err(|_| Error::Unconfirmed)?;
        if stop.load(Ordering::SeqCst) {
            break;
        }
        let https_pending = https
            .as_ref()
            .is_some_and(FixedRecordHttpsListener::response_send_pending);
        let http_pending = http
            .as_ref()
            .is_some_and(FixedRecordLoopbackListener::response_send_pending);
        if !https_pending && !http_pending {
            listener
                .serve_source_status_if_pending()
                .map_err(|_| Error::Unconfirmed)?;
            listener
                .serve_evaluation_if_pending()
                .map_err(|_| Error::Unconfirmed)?;
            listener
                .serve_backup_if_pending()
                .map_err(|_| Error::Unconfirmed)?;
        }
        if stop.load(Ordering::SeqCst) {
            break;
        }
        listener
            .serve_configuration_if_pending()
            .map_err(|error| match error {
                ConfigError::ResponseLost(_) => Error::ConfigResponseLost,
                ConfigError::Transport(_) => Error::Unconfirmed,
            })?;
        if stop.load(Ordering::SeqCst) {
            break;
        }
        if let Some((options, active)) = https_options
            .zip(https.as_mut())
            .filter(|_| reload.swap(false, Ordering::SeqCst))
        {
            let message = match lngnb::server_tls::load_server_config(&options.cert, &options.key) {
                Ok(config) => {
                    active.replace_config(config);
                    "HTTPS証明書と秘密鍵を再読込みしました。"
                }
                Err(_) => {
                    drop(https.take());
                    intake.drop_https();
                    "HTTPS証明書または秘密鍵の再読込みに失敗し、HTTPS待受けを停止しました。"
                }
            };
            writeln!(output, "{message}")
                .and_then(|()| output.flush())
                .map_err(|_| Error::Unconfirmed)?;
        }
        if stop.load(Ordering::SeqCst) {
            break;
        }
        intake
            .accept(http.as_ref(), https.as_ref())
            .map_err(|_| Error::Unconfirmed)?;
        if let Some(http) = http.as_mut().filter(|_| !https_pending) {
            listener
                .serve_admitted_http(
                    http,
                    if http_pending {
                        None
                    } else {
                        intake.next_http()
                    },
                )
                .map_err(|_| Error::Unconfirmed)?;
        }
        if stop.load(Ordering::SeqCst) {
            break;
        }
        let http_pending = http
            .as_ref()
            .is_some_and(FixedRecordLoopbackListener::response_send_pending);
        if let Some(https) = https.as_mut().filter(|_| !http_pending) {
            listener
                .serve_admitted_https(
                    https,
                    Instant::now() + Duration::from_secs(2),
                    if https_pending {
                        None
                    } else {
                        intake.next_https()
                    },
                )
                .map_err(|_| Error::Unconfirmed)?;
        }
        if stop.load(Ordering::SeqCst) {
            break;
        }
        let ipc_wait = if intake.has_pending()
            || http_pending
            || https
                .as_ref()
                .is_some_and(FixedRecordHttpsListener::response_send_pending)
        {
            Duration::from_millis(5)
        } else {
            Duration::from_millis(100)
        };
        let mut connection = match listener.accept_for(ipc_wait) {
            Ok(connection) => connection,
            Err(TransportError::Timeout) => continue,
            Err(_) => return Err(Error::Unconfirmed),
        };
        if stop.load(Ordering::SeqCst) {
            break;
        }
        // 途中frame・不正Record・保存失敗・応答喪失のどれでもfinishへ進めない。
        connection
            .serve_request_with_interrupt(|| {
                if let Some(http) = &mut http {
                    http.interrupt_response_send();
                }
                if let Some(https) = &mut https {
                    https.interrupt_response_send();
                }
            })
            .map_err(|_| Error::Unconfirmed)?;
    }
    // Connectionは全て終結済み。socket整理の失敗でもfinishしない。
    drop(https);
    drop(http);
    drop(intake);
    let writer = listener.close_writer().map_err(|_| Error::Unconfirmed)?;
    writer.finish().map_err(|_| Error::Unconfirmed)?;
    output
        .write_all("管理受理側の受付を停止し、ローカル保存sessionを正常終了しました。全資料保存・公開・復旧完了の判定ではありません。\n".as_bytes())
        .and_then(|()| output.flush())
        .map_err(|_| Error::StoppedOutput)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_evaluation_time_is_scoped_to_parent_evaluation() {
        let defaults = LocalStartupBudget::default();
        assert!(defaults.evaluation_elapsed.is_none());
        assert_eq!(
            Config::default().startup_budget().evaluation_elapsed,
            Some(EvaluationLimits::default().elapsed)
        );
        for value in [1, 30_000, 60_000] {
            let overrides = Overrides {
                startup_evaluation_timeout_ms: Some(value),
                ..Overrides::default()
            };
            let config = overrides
                .resolve(Some(Config::default().saved_values()))
                .unwrap();
            let budget = config.startup_budget();
            assert_eq!(config.startup_evaluation_timeout_ms, value);
            assert_eq!(
                budget.evaluation_elapsed,
                Some(Duration::from_millis(value))
            );
            assert_eq!(budget.blobs.elapsed, defaults.blobs.elapsed);
            assert_eq!(budget.records.elapsed, defaults.records.elapsed);
            assert_eq!(budget.inspection.elapsed, defaults.inspection.elapsed);
            assert_eq!(budget.inspection.records, defaults.inspection.records);
            assert_eq!(budget.inspection.bytes, defaults.inspection.bytes);
            assert_eq!(budget.inspection.blob_files, defaults.inspection.blob_files);
            assert_eq!(budget.inspection.blob_bytes, defaults.inspection.blob_bytes);
            assert_eq!(budget.evaluation.nodes, defaults.evaluation.nodes);
            let limits = overrides.storage_limits();
            let expected = Limits::default();
            assert_eq!(
                limits.sql_inspection.elapsed,
                expected.sql_inspection.elapsed
            );
            assert_eq!(
                limits.sql_inspection.callbacks,
                expected.sql_inspection.callbacks
            );
            assert_eq!(config.saved_values(), Config::default().saved_values());
        }
        for value in [0, 60_001, u64::MAX] {
            assert!(
                Config::default()
                    .with_startup_evaluation_timeout(Some(value))
                    .is_none()
            );
        }
    }

    #[test]
    fn startup_blob_input_time_only_tightens_payload_preparation() {
        let defaults = LocalStartupBudget::default();
        assert_eq!(
            Config::default().startup_budget().blobs.elapsed,
            defaults.blobs.elapsed
        );
        for value in [1, 30_000, 60_000] {
            let overrides = Overrides {
                startup_blob_input_timeout_ms: Some(value),
                ..Overrides::default()
            };
            let config = overrides
                .resolve(Some(Config::default().saved_values()))
                .unwrap();
            let budget = config.startup_budget();
            assert_eq!(config.startup_blob_input_timeout_ms, value);
            assert_eq!(budget.blobs.elapsed, Duration::from_millis(value));
            assert_eq!(budget.records.elapsed, defaults.records.elapsed);
            assert_eq!(budget.inspection.elapsed, defaults.inspection.elapsed);
            assert_eq!(budget.inspection.records, defaults.inspection.records);
            assert_eq!(budget.inspection.bytes, defaults.inspection.bytes);
            assert_eq!(budget.inspection.blob_files, defaults.inspection.blob_files);
            assert_eq!(budget.inspection.blob_bytes, defaults.inspection.blob_bytes);
            assert_eq!(budget.evaluation.nodes, defaults.evaluation.nodes);
            let limits = overrides.storage_limits();
            let expected = Limits::default();
            assert_eq!(
                limits.sql_inspection.elapsed,
                expected.sql_inspection.elapsed
            );
            assert_eq!(
                limits.sql_inspection.callbacks,
                expected.sql_inspection.callbacks
            );
            assert_eq!(config.saved_values(), Config::default().saved_values());
        }
        for value in [0, 60_001, u64::MAX] {
            assert!(
                Config::default()
                    .with_startup_blob_input_timeout(Some(value))
                    .is_none()
            );
        }
    }

    #[test]
    fn startup_record_input_time_only_tightens_dependency_collection() {
        let defaults = LocalStartupBudget::default();
        assert_eq!(
            Config::default().startup_budget().records.elapsed,
            defaults.records.elapsed
        );
        for value in [1, 30_000, 60_000] {
            let overrides = Overrides {
                startup_record_input_timeout_ms: Some(value),
                ..Overrides::default()
            };
            let config = overrides
                .resolve(Some(Config::default().saved_values()))
                .unwrap();
            let budget = config.startup_budget();
            assert_eq!(config.startup_record_input_timeout_ms, value);
            assert_eq!(budget.records.elapsed, Duration::from_millis(value));
            assert_eq!(budget.inspection.elapsed, defaults.inspection.elapsed);
            assert_eq!(budget.inspection.records, defaults.inspection.records);
            assert_eq!(budget.inspection.bytes, defaults.inspection.bytes);
            assert_eq!(budget.inspection.blob_files, defaults.inspection.blob_files);
            assert_eq!(budget.inspection.blob_bytes, defaults.inspection.blob_bytes);
            assert_eq!(budget.blobs.elapsed, defaults.blobs.elapsed);
            assert_eq!(budget.evaluation.nodes, defaults.evaluation.nodes);
            let limits = overrides.storage_limits();
            let expected = Limits::default();
            assert_eq!(
                limits.sql_inspection.elapsed,
                expected.sql_inspection.elapsed
            );
            assert_eq!(
                limits.sql_inspection.callbacks,
                expected.sql_inspection.callbacks
            );
            assert_eq!(config.saved_values(), Config::default().saved_values());
        }
        for value in [0, 60_001, u64::MAX] {
            assert!(
                Config::default()
                    .with_startup_record_input_timeout(Some(value))
                    .is_none()
            );
        }
    }

    #[test]
    fn startup_inspection_time_only_tightens_local_record_and_physical_blob_steps() {
        let defaults = LocalStartupBudget::default();
        assert_eq!(
            Config::default().startup_budget().inspection.elapsed,
            defaults.inspection.elapsed
        );
        for value in [1, 30_000, 60_000] {
            let overrides = Overrides {
                startup_inspection_timeout_ms: Some(value),
                ..Overrides::default()
            };
            let config = overrides
                .resolve(Some(Config::default().saved_values()))
                .unwrap();
            let budget = config.startup_budget();
            assert_eq!(config.startup_inspection_timeout_ms, value);
            assert_eq!(budget.inspection.elapsed, Duration::from_millis(value));
            assert_eq!(budget.inspection.records, defaults.inspection.records);
            assert_eq!(budget.inspection.bytes, defaults.inspection.bytes);
            assert_eq!(budget.inspection.blob_files, defaults.inspection.blob_files);
            assert_eq!(budget.inspection.blob_bytes, defaults.inspection.blob_bytes);
            assert_eq!(budget.records.elapsed, defaults.records.elapsed);
            assert_eq!(budget.blobs.elapsed, defaults.blobs.elapsed);
            assert_eq!(budget.evaluation.nodes, defaults.evaluation.nodes);
            let limits = overrides.storage_limits();
            let expected = Limits::default();
            assert_eq!(
                limits.sql_inspection.elapsed,
                expected.sql_inspection.elapsed
            );
            assert_eq!(
                limits.sql_inspection.callbacks,
                expected.sql_inspection.callbacks
            );
            assert_eq!(config.saved_values(), Config::default().saved_values());
        }
        for value in [0, 60_001, u64::MAX] {
            assert!(
                Config::default()
                    .with_startup_inspection_timeout(Some(value))
                    .is_none()
            );
        }
    }

    #[test]
    fn sql_time_budget_is_resolved_before_open_without_changing_other_limits_or_saving() {
        let defaults = Limits::default();
        assert_eq!(
            Duration::from_millis(Config::default().sql_inspection_timeout_ms),
            defaults.sql_inspection.elapsed
        );
        for value in [1, 30_000, 60_000] {
            let overrides = Overrides {
                sql_inspection_timeout_ms: Some(value),
                sql_inspection_callbacks: Some(50_000),
                ..Overrides::default()
            };
            let limits = overrides.storage_limits();
            let config = overrides
                .resolve(Some(Config::default().saved_values()))
                .unwrap();
            assert_eq!(limits.sql_inspection.elapsed, Duration::from_millis(value));
            assert_eq!(config.sql_inspection_timeout_ms, value);
            assert_eq!(limits.sql_inspection.callbacks, 50_000);
            assert_eq!(config.sql_inspection_callbacks, 50_000);
            assert_eq!(limits.scan_records, defaults.scan_records);
            assert_eq!(limits.session_bytes, defaults.session_bytes);
            let budget = config.startup_budget();
            let expected = LocalStartupBudget::default();
            assert_eq!(budget.inspection.elapsed, expected.inspection.elapsed);
            assert_eq!(budget.records.elapsed, expected.records.elapsed);
            assert_eq!(budget.blobs.elapsed, expected.blobs.elapsed);
            assert_eq!(budget.evaluation.nodes, expected.evaluation.nodes);
            assert_eq!(config.saved_values(), Config::default().saved_values());
        }
        for value in [0, 60_001, u64::MAX] {
            assert!(
                Config::default()
                    .with_sql_inspection_timeout(Some(value))
                    .is_none()
            );
        }
        assert_eq!(
            Overrides::default().storage_limits().sql_inspection.elapsed,
            defaults.sql_inspection.elapsed
        );
    }

    #[test]
    fn sql_callback_budget_is_resolved_before_open_without_changing_time_or_saved_values() {
        let defaults = Limits::default();
        assert_eq!(
            Config::default().sql_inspection_callbacks,
            defaults.sql_inspection.callbacks
        );
        for value in [1, 100_000] {
            let overrides = Overrides {
                sql_inspection_callbacks: Some(value),
                ..Overrides::default()
            };
            let limits = overrides.storage_limits();
            let config = overrides
                .resolve(Some(Config::default().saved_values()))
                .unwrap();
            assert_eq!(limits.sql_inspection.callbacks, value);
            assert_eq!(config.sql_inspection_callbacks, value);
            assert_eq!(
                limits.sql_inspection.elapsed,
                defaults.sql_inspection.elapsed
            );
            assert_eq!(limits.scan_records, defaults.scan_records);
            assert_eq!(limits.session_bytes, defaults.session_bytes);
            assert_eq!(
                config.startup_budget().evaluation.nodes,
                LocalStartupBudget::default().evaluation.nodes
            );
            assert_eq!(config.saved_values(), Config::default().saved_values());
        }
        for value in [0, 100_001, u64::MAX] {
            assert!(
                Config::default()
                    .with_sql_inspection_callbacks(Some(value))
                    .is_none()
            );
        }
        assert_eq!(
            Overrides::default()
                .storage_limits()
                .sql_inspection
                .callbacks,
            100_000
        );
    }

    #[test]
    fn startup_evaluation_budget_only_tightens_new_assessment_count_without_saving() {
        let defaults = LocalStartupBudget::default();
        assert_eq!(
            Config::default().startup_evaluation_records_per_step,
            defaults.evaluation.nodes
        );
        for value in [1, 32] {
            let config = Config::default()
                .with_startup_evaluation_records(Some(value))
                .unwrap();
            let budget = config.startup_budget();
            assert_eq!(budget.evaluation.nodes, value);
            assert_eq!(budget.records.records, defaults.records.records);
            assert_eq!(budget.records.edges, defaults.records.edges);
            assert_eq!(budget.records.bytes, defaults.records.bytes);
            assert_eq!(budget.records.elapsed, defaults.records.elapsed);
            assert_eq!(budget.blobs.targets, defaults.blobs.targets);
            assert_eq!(config.saved_values(), Config::default().saved_values());
        }
        for value in [0, 33, u64::MAX] {
            assert!(
                Config::default()
                    .with_startup_evaluation_records(Some(value))
                    .is_none()
            );
        }
        let saved = Config::default().saved_values();
        assert_eq!(
            Overrides::default()
                .resolve(Some(saved))
                .unwrap()
                .startup_evaluation_records_per_step,
            32
        );
        assert_eq!(
            Overrides {
                startup_evaluation_records_per_step: Some(1),
                ..Overrides::default()
            }
            .resolve(Some(saved))
            .unwrap()
            .startup_evaluation_records_per_step,
            1
        );
    }

    #[test]
    fn startup_record_edge_budget_is_bounded_and_does_not_change_other_budgets_or_saved_values() {
        let defaults = LocalStartupBudget::default();
        for value in [1, 100_000] {
            let config = Config::default()
                .with_startup_record_edges(Some(value))
                .unwrap();
            let budget = config.startup_budget();
            assert_eq!(budget.records.edges, value);
            assert_eq!(budget.records.records, defaults.records.records);
            assert_eq!(budget.records.bytes, defaults.records.bytes);
            assert_eq!(budget.records.elapsed, defaults.records.elapsed);
            assert_eq!(budget.inspection.blob_files, defaults.inspection.blob_files);
            assert_eq!(budget.blobs.bytes, defaults.blobs.bytes);
            assert_eq!(config.saved_values(), Config::default().saved_values());
        }
        for value in [0, 100_001, u64::MAX] {
            assert!(
                Config::default()
                    .with_startup_record_edges(Some(value))
                    .is_none()
            );
        }
        let saved = Config::default().saved_values();
        assert_eq!(
            Overrides::default()
                .resolve(Some(saved))
                .unwrap()
                .startup_record_edges_per_step,
            100_000
        );
        assert_eq!(
            Overrides {
                startup_record_edges_per_step: Some(1),
                ..Overrides::default()
            }
            .resolve(Some(saved))
            .unwrap()
            .startup_record_edges_per_step,
            1
        );
    }

    #[test]
    fn startup_blob_target_budget_is_bounded_and_separate_from_bytes_and_saved_values() {
        let defaults = LocalStartupBudget::default();
        for value in [1, 10_000] {
            let config = Config::default()
                .with_startup_blob_targets(Some(value))
                .unwrap();
            let budget = config.startup_budget();
            assert_eq!(budget.inspection.blob_files, value);
            assert_eq!(budget.blobs.targets, value);
            assert_eq!(budget.inspection.records, defaults.inspection.records);
            assert_eq!(budget.inspection.blob_bytes, defaults.inspection.blob_bytes);
            assert_eq!(budget.blobs.bytes, defaults.blobs.bytes);
            assert_eq!(budget.blobs.elapsed, defaults.blobs.elapsed);
            assert_eq!(config.saved_values(), Config::default().saved_values());
        }
        for value in [0, 10_001, u64::MAX] {
            assert!(
                Config::default()
                    .with_startup_blob_targets(Some(value))
                    .is_none()
            );
        }
        let saved = Config::default().saved_values();
        assert_eq!(
            Overrides::default()
                .resolve(Some(saved))
                .unwrap()
                .startup_blob_targets_per_step,
            10_000
        );
        assert_eq!(
            Overrides {
                startup_blob_targets_per_step: Some(1),
                ..Overrides::default()
            }
            .resolve(Some(saved))
            .unwrap()
            .startup_blob_targets_per_step,
            1
        );
    }

    #[test]
    fn startup_blob_byte_budget_is_bounded_and_does_not_change_other_budgets_or_saved_values() {
        let defaults = LocalStartupBudget::default();
        for value in [1, 64 * 1024 * 1024] {
            let config = Config::default()
                .with_startup_blob_bytes(Some(value))
                .unwrap();
            let budget = config.startup_budget();
            assert_eq!(budget.inspection.blob_bytes, value);
            assert_eq!(budget.blobs.bytes, value);
            assert_eq!(budget.inspection.bytes, defaults.inspection.bytes);
            assert_eq!(budget.records.bytes, defaults.records.bytes);
            assert_eq!(budget.inspection.blob_files, defaults.inspection.blob_files);
            assert_eq!(budget.blobs.targets, defaults.blobs.targets);
            assert_eq!(budget.blobs.elapsed, defaults.blobs.elapsed);
            assert_eq!(config.saved_values(), Config::default().saved_values());
        }
        for value in [0, 64 * 1024 * 1024 + 1, u64::MAX] {
            assert!(
                Config::default()
                    .with_startup_blob_bytes(Some(value))
                    .is_none()
            );
        }
        let saved = Config::default().saved_values();
        assert_eq!(
            Overrides::default()
                .resolve(Some(saved))
                .unwrap()
                .startup_blob_bytes_per_step,
            64 * 1024 * 1024
        );
        assert_eq!(
            Overrides {
                startup_blob_bytes_per_step: Some(2048),
                ..Overrides::default()
            }
            .resolve(Some(saved))
            .unwrap()
            .startup_blob_bytes_per_step,
            2048
        );
    }

    #[test]
    fn startup_record_byte_budget_is_bounded_and_separate_from_saved_values() {
        let defaults = LocalStartupBudget::default();
        for value in [1, 64 * 1024 * 1024] {
            let config = Config::default()
                .with_startup_record_bytes(Some(value))
                .unwrap();
            let budget = config.startup_budget();
            assert_eq!(budget.inspection.bytes, value);
            assert_eq!(budget.records.bytes, value);
            assert_eq!(budget.inspection.records, defaults.inspection.records);
            assert_eq!(budget.records.edges, defaults.records.edges);
            assert_eq!(budget.inspection.blob_bytes, defaults.inspection.blob_bytes);
            assert_eq!(budget.blobs.bytes, defaults.blobs.bytes);
            assert_eq!(budget.inspection.elapsed, defaults.inspection.elapsed);
            assert_eq!(config.saved_values(), Config::default().saved_values());
        }
        for value in [0, 64 * 1024 * 1024 + 1, u64::MAX] {
            assert!(
                Config::default()
                    .with_startup_record_bytes(Some(value))
                    .is_none()
            );
        }
        let saved = Config::default().saved_values();
        assert_eq!(
            Overrides::default()
                .resolve(Some(saved))
                .unwrap()
                .startup_record_bytes_per_step,
            64 * 1024 * 1024
        );
        assert_eq!(
            Overrides {
                startup_record_bytes_per_step: Some(1024),
                ..Overrides::default()
            }
            .resolve(Some(saved))
            .unwrap()
            .startup_record_bytes_per_step,
            1024
        );
    }

    #[test]
    fn overrides_resolve_per_field_without_hiding_invalid_saved_values() {
        let saved = lngnb::storage::AdminConfig {
            request_timeout_ms: 500,
            max_new_records: 7,
            max_diagnostic_records: 8,
            startup_records_per_step: 1,
        };
        assert_eq!(Overrides::default().resolve(None), Some(Config::default()));
        assert_eq!(
            Overrides::default()
                .resolve(Some(saved))
                .unwrap()
                .saved_values(),
            saved
        );
        let explicit = Overrides {
            timeout_ms: Some(30_000),
            max_new_records: Some(10_000),
            ..Overrides::default()
        };
        let resolved = explicit.resolve(Some(saved)).unwrap().saved_values();
        assert_eq!(resolved.request_timeout_ms, 30_000);
        assert_eq!(resolved.max_new_records, 10_000);
        assert_eq!(resolved.max_diagnostic_records, 8);
        assert_eq!(resolved.startup_records_per_step, 1);
        let invalid = lngnb::storage::AdminConfig {
            request_timeout_ms: 0,
            ..saved
        };
        assert!(explicit.resolve(Some(invalid)).is_none());
    }

    #[test]
    fn failure_boundaries_do_not_disclose_sources_or_claim_recovery() {
        for (error, code) in [
            (Error::Signal, 1),
            (Error::Unconfirmed, 3),
            (Error::StoppedOutput, 1),
        ] {
            assert_eq!(error.exit_code(), code);
            assert!(std::error::Error::source(&error).is_none());
        }
        assert!(
            Error::Unconfirmed
                .to_string()
                .contains("正常停止・復旧完了とは扱いません")
        );
        assert!(Error::StoppedOutput.to_string().contains("正常終了後"));
    }

    #[test]
    fn runtime_config_only_tightens_existing_defaults() {
        assert_eq!(Config::checked(None, None), Some(Config::default()));
        assert_eq!(
            Config::default().max_new_records,
            Limits::default().session_records
        );
        assert_eq!(Config::default().timeout_ms, 30_000);
        assert_eq!(Config::default().max_diagnostic_records, 10_000);
        assert_eq!(
            Config::default().with_diagnostic_records(None),
            Some(Config::default())
        );
        for value in [1, 10_000] {
            assert_eq!(
                Config::default()
                    .with_diagnostic_records(Some(value))
                    .unwrap()
                    .max_diagnostic_records,
                value
            );
        }
        for value in [0, 10_001, u64::MAX] {
            assert!(
                Config::default()
                    .with_diagnostic_records(Some(value))
                    .is_none()
            );
        }

        let defaults = LocalStartupBudget::default();
        assert_eq!(
            Config::default().startup_records_per_step,
            defaults.inspection.records
        );
        assert_eq!(
            Config::default().startup_records_per_step,
            defaults.records.records
        );
        assert_eq!(
            Config::default().with_startup_records(None),
            Some(Config::default())
        );
        for n in [1, 10_000] {
            let config = Config::default().with_startup_records(Some(n)).unwrap();
            let budget = config.startup_budget();
            assert_eq!(budget.inspection.records, n);
            assert_eq!(budget.records.records, n);
            assert_eq!(budget.inspection.bytes, defaults.inspection.bytes);
            assert_eq!(budget.records.edges, defaults.records.edges);
            assert_eq!(config.max_diagnostic_records, 10_000);
        }
        for n in [0, 10_001, u64::MAX] {
            assert!(Config::default().with_startup_records(Some(n)).is_none());
        }
        assert!(Config::checked(Some(1), Some(1)).is_some());
        assert!(Config::checked(Some(30_000), Some(10_000)).is_some());
        for (timeout, records) in [
            (0, 1),
            (30_001, 1),
            (1, 0),
            (1, 10_001),
            (u64::MAX, u64::MAX),
        ] {
            assert!(Config::checked(Some(timeout), Some(records)).is_none());
        }
    }
}
