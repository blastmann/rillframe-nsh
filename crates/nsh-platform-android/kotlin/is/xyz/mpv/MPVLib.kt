package `is`.xyz.mpv

import android.content.Context
import android.graphics.Bitmap
import android.view.Surface
import java.util.concurrent.CopyOnWriteArrayList

/** Kotlin facade that preserves the static JVM/JNI contract expected by libmpv. */
object MPVLib {
    init {
        System.loadLibrary("mpv")
        System.loadLibrary("player")
    }

    private val observers = CopyOnWriteArrayList<EventObserver>()
    private val logObservers = CopyOnWriteArrayList<LogObserver>()

    @JvmStatic external fun create(context: Context)
    @JvmStatic external fun init()
    @JvmStatic external fun destroy()
    @JvmStatic external fun attachSurface(surface: Surface)
    @JvmStatic external fun detachSurface()
    @JvmStatic external fun command(command: Array<String>)
    @JvmStatic external fun setOptionString(name: String, value: String): Int
    @JvmStatic external fun getPropertyInt(name: String): Int?
    @JvmStatic external fun setPropertyInt(name: String, value: Int)
    @JvmStatic external fun getPropertyDouble(name: String): Double?
    @JvmStatic external fun setPropertyDouble(name: String, value: Double)
    @JvmStatic external fun getPropertyBoolean(name: String): Boolean?
    @JvmStatic external fun setPropertyBoolean(name: String, value: Boolean)
    @JvmStatic external fun getPropertyString(name: String): String?
    @JvmStatic external fun setPropertyString(name: String, value: String?)
    @JvmStatic external fun observeProperty(name: String, format: Int)
    @JvmStatic external fun grabThumbnail(dimension: Int): Bitmap?

    @JvmStatic fun addObserver(observer: EventObserver) { observers.addIfAbsent(observer) }
    @JvmStatic fun removeObserver(observer: EventObserver) { observers.remove(observer) }
    @JvmStatic fun addLogObserver(observer: LogObserver) { logObservers.addIfAbsent(observer) }
    @JvmStatic fun removeLogObserver(observer: LogObserver) { logObservers.remove(observer) }

    @JvmStatic fun eventProperty(property: String) {
        observers.forEach { it.eventProperty(property) }
    }
    @JvmStatic fun eventProperty(property: String, value: Long) {
        observers.forEach { it.eventProperty(property, value) }
    }
    @JvmStatic fun eventProperty(property: String, value: Boolean) {
        observers.forEach { it.eventProperty(property, value) }
    }
    @JvmStatic fun eventProperty(property: String, value: Double) {
        observers.forEach { it.eventProperty(property, value) }
    }
    @JvmStatic fun eventProperty(property: String, value: String?) {
        observers.forEach { it.eventProperty(property, value) }
    }
    @JvmStatic fun event(eventId: Int) {
        observers.forEach { it.event(eventId) }
    }
    @JvmStatic fun logMessage(prefix: String, level: Int, text: String) {
        logObservers.forEach { it.logMessage(prefix, level, text) }
    }

    interface EventObserver {
        fun eventProperty(property: String)
        fun eventProperty(property: String, value: Long)
        fun eventProperty(property: String, value: Boolean)
        fun eventProperty(property: String, value: Double)
        fun eventProperty(property: String, value: String?)
        fun event(eventId: Int)
    }

    interface LogObserver { fun logMessage(prefix: String, level: Int, text: String) }

    object Format {
        const val NONE = 0
        const val STRING = 1
        const val OSD_STRING = 2
        const val FLAG = 3
        const val INT64 = 4
        const val DOUBLE = 5
        const val NODE = 6
        const val NODE_ARRAY = 7
        const val NODE_MAP = 8
        const val BYTE_ARRAY = 9
    }

    object Event {
        const val SHUTDOWN = 1
        const val LOG_MESSAGE = 2
        const val START_FILE = 6
        const val END_FILE = 7
        const val FILE_LOADED = 8
        const val PLAYBACK_RESTART = 21
        const val PROPERTY_CHANGE = 22
    }
}
