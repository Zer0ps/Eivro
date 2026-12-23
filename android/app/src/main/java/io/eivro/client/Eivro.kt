package io.eivro.client

import android.app.Application
import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.os.Handler
import android.os.Looper
import java.util.concurrent.Executors

internal enum class Phase {
    OFF,
    STARTING,
    ON,
    WAITING,
    STOPPING,
}

internal data class SessionState(
    val phase: Phase = Phase.OFF,
    val message: String = "",
    val server: Server? = null,
    val alwaysOn: Boolean = false,
    val lockdown: Boolean = false,
    val details: String = "",
) {
    val name
        get() = server?.name.orEmpty()
}

class Eivro : Application() {
    private val worker = Executors.newSingleThreadExecutor()
    private val requests = Executors.newSingleThreadExecutor()
    private val store by lazy { Store(this) }
    private val main = Handler(Looper.getMainLooper())
    private var startupChecked = false
    @Volatile internal var jobRunning = false
    private val refreshing = mutableSetOf<String>()
    private val listeners = mutableSetOf<() -> Unit>()
    @Volatile
    internal var prefs = Preferences()
        private set

    @Volatile
    internal var loaded = false
        private set

    @Volatile
    internal var storageFailure = false
        private set

    internal var session = SessionState()
        private set

    // A grant belongs to this connection only. A changed URI, process restart
    // or completed disconnect must never inherit consent from another profile.
    internal var proxyConsent: Server? = null

    internal fun needsConsent(server: Server) =
        server.plainProxy && !server.sameConnection(proxyConsent)

    internal var refreshVpnPolicy: (() -> Unit)? = null

    internal var toast = ""
    internal var importing = false
        private set

    override fun onCreate() {
        super.onCreate()
        worker.execute {
            try {
                prefs = store.read()
                loaded = true
            } catch (_: Exception) {
                storageFailure = true
            }
            if (loaded) schedule(onlyMissing = true)
            main.post(::changed)
        }
    }

    internal fun listen(callback: () -> Unit) {
        listeners.add(callback)
    }

    internal fun remove(callback: () -> Unit) {
        listeners.remove(callback)
    }

    private var changePending = false

    private fun changed() {
        // A refresh at launch can enqueue many subscriptions in the same turn.
        // Render the final state once and don't wake an invisible Activity.
        if (changePending || listeners.isEmpty()) return
        changePending = true
        main.post {
            changePending = false
            listeners.toList().forEach { it() }
        }
    }

    internal fun publish(next: SessionState) {
        if (next.phase == Phase.OFF || next.server?.plainProxy == false) proxyConsent = null
        session = next
        changed()
    }

    internal fun afterLoad(result: (Preferences?) -> Unit) {
        worker.execute { main.post { result(prefs.takeIf { loaded }) } }
    }

    internal fun save(change: (Preferences) -> Preferences, done: (Boolean) -> Unit = {}) {
        worker.execute {
            var ok = false
            try {
                if (!loaded) throw Problem("Сначала откройте хранилище.")
                val next = change(prefs)
                if (next != prefs) {
                    val dueChanged = next.nextUpdate != prefs.nextUpdate
                    val selectionChanged = next.server?.uri != prefs.server?.uri
                    store.save(next)
                    prefs = next
                    if (selectionChanged)
                        main.post {
                            if (session.phase == Phase.OFF && session.message.isNotEmpty())
                                publish(SessionState())
                        }
                    if (dueChanged && !jobRunning) schedule()
                }
                ok = true
            } catch (e: Exception) {
                val error = if (e is Problem) e.text else "Не удалось сохранить данные."
                main.post { toast = error }
            }
            main.post {
                done(ok)
                changed()
            }
        }
    }

    internal fun add(loader: () -> Group, complete: (Boolean) -> Unit) {
        if (importing) return
        importing = true
        changed()
        requests.execute {
            try {
                val group = loader()
                save({ value ->
                    val old =
                        value.groups.find { group.source.isNotEmpty() && it.source == group.source }
                    if (old != null) {
                        value.replace(old.refreshed(group))
                    } else {
                        if (value.groups.size >= 64)
                            throw Problem("Можно сохранить до 64 подписок.")
                        value.copy(
                            groups = value.groups + group,
                            active = value.active.ifBlank { group.id },
                        )
                    }
                }) { ok ->
                    importing = false
                    complete(ok)
                }
            } catch (e: Exception) {
                main.post {
                    importing = false
                    toast = describeFailure(e)
                    complete(false)
                    changed()
                }
            }
        }
    }

    internal fun checkOnLaunch() {
        if (startupChecked || !loaded) return
        startupChecked = true
        val now = System.currentTimeMillis()
        prefs.groups
            .filter { it.scheduled && now - it.updated >= 300_000 && it.retryAt <= now }
            .forEach { refresh(it) }
    }

    internal fun isRefreshing(id: String) = refreshing.contains(id)

    internal fun refresh(snapshot: Group, done: () -> Unit = {}) {
        if (snapshot.source.isEmpty() || !refreshing.add(snapshot.id)) {
            done()
            return
        }
        changed()
        requests.execute {
            // A queued refresh may outlive removal of the source or its trust grant.
            if (
                prefs.groups.none {
                    it.id == snapshot.id &&
                        it.source == snapshot.source &&
                        it.ca == snapshot.ca &&
                        it.updated == snapshot.updated
                }
            ) {
                main.post {
                    refreshing.remove(snapshot.id)
                    done()
                    changed()
                }
                return@execute
            }
            val result = runCatching { Subscriptions.download(snapshot.source, snapshot.ca) }
            save({ current ->
                val saved = current.groups.firstOrNull { it.id == snapshot.id }
                if (
                    saved == null ||
                        saved.source != snapshot.source ||
                        saved.ca != snapshot.ca ||
                        saved.updated != snapshot.updated
                )
                    current
                else {
                    val updated = result.getOrNull()
                    if (updated != null) current.replace(saved.refreshed(updated))
                    else
                        current.replace(
                            saved.copy(
                                retryAt = System.currentTimeMillis() + 900_000,
                                failure =
                                    (result.exceptionOrNull() as? Exception)?.let(::describeFailure)
                                        ?: "Обновление не удалось.",
                            ),
                        )
                }
            }) {
                refreshing.remove(snapshot.id)
                done()
            }
        }
    }

    // Scheduling is best effort. A scheduler error after an atomic save must
    // never turn a valid vault into a storage error or repeat a completed import.
    internal fun schedule(onlyMissing: Boolean = false) {
        try {
            scheduleUpdate(onlyMissing)
        } catch (_: RuntimeException) {
            main.post {
                toast = "Android не запланировал обновление. Обновите подписку вручную."
                changed()
            }
        }
    }

    private fun scheduleUpdate(onlyMissing: Boolean) {
        val scheduler = getSystemService(JobScheduler::class.java)
        // A persisted job also starts the Application. Do not cancel its own refresh.
        if (onlyMissing && scheduler.getPendingJob(UPDATE_JOB) != null) return
        val due = prefs.nextUpdate
        if (due == null) {
            if (!onlyMissing) scheduler.cancel(UPDATE_JOB)
            return
        }
        val delay = maxOf(60_000L, due - System.currentTimeMillis())
        val job =
            JobInfo.Builder(UPDATE_JOB, ComponentName(this, SubscriptionJob::class.java))
                .setMinimumLatency(delay)
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                .setPersisted(true)
                .build()
        check(scheduler.schedule(job) == JobScheduler.RESULT_SUCCESS)
    }

    companion object {
        private const val UPDATE_JOB = 41
    }
}

class SubscriptionJob : JobService() {
    private var running: JobParameters? = null

    override fun onStartJob(params: JobParameters): Boolean {
        running = params
        val app = application as Eivro
        app.jobRunning = true
        app.afterLoad { settings ->
            if (running !== params) return@afterLoad
            val due =
                settings?.groups.orEmpty().filter {
                    it.scheduled && it.due <= System.currentTimeMillis()
                }
            var left = due.size
            fun finish() {
                if (running === params) {
                    running = null
                    app.jobRunning = false
                    jobFinished(params, settings == null)
                    if (settings != null) app.schedule()
                }
            }
            if (left == 0) finish()
            else due.forEach { group -> app.refresh(group) { if (--left == 0) finish() } }
        }
        return true
    }

    override fun onStopJob(params: JobParameters): Boolean {
        running = null
        (application as Eivro).jobRunning = false
        return true
    }
}
