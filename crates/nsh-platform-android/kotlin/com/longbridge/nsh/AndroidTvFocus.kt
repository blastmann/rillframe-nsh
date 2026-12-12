package com.longbridge.nsh

import android.content.res.Configuration
import android.view.KeyEvent
import android.view.View
import android.view.ViewGroup
import java.util.WeakHashMap

/** Native Shell focus, press and link actions produced by a TV remote. */
interface DpadFocusCallbacks {
    fun focusChanged(id: Int, focused: Boolean)
    fun pressedChanged(id: Int, pressed: Boolean)
    fun longPressDelay(id: Int): Long
    fun longPressed(id: Int)
    fun activate(id: Int)
}

/** Android TV focus and remote-key handling for NSH host views. */
object AndroidTvFocus {
    private val controllers = WeakHashMap<View, FocusController>()

    /** Keeps the upstream touch-screen focus policy and gives TV children first focus. */
    @JvmStatic
    fun configureHost(host: ViewGroup) {
        val television = isTelevision(host)
        host.isFocusable = true
        host.isFocusableInTouchMode = !television
        host.descendantFocusability = if (television) {
            ViewGroup.FOCUS_AFTER_DESCENDANTS
        } else {
            ViewGroup.FOCUS_BEFORE_DESCENDANTS
        }
    }

    /** Applies NSH focus-stop policy on TV; phones keep the upstream touch behavior. */
    @JvmStatic
    fun configureView(
        view: View,
        id: Int,
        focusStop: Boolean,
        takesPresses: Boolean,
        observesFocus: Boolean,
        allowProgrammaticFocus: Boolean,
        callbacks: DpadFocusCallbacks,
    ) {
        if (!isTelevision(view)) {
            controllers.remove(view)?.dispose(view, restoreFocusability = true)
            return
        }

        val controller = controllers[view] ?: FocusController(
            originalFocusable = view.isFocusable,
            originalFocusableInTouchMode = view.isFocusableInTouchMode,
            originalFocusListener = view.onFocusChangeListener,
        ).also { controllers[view] = it }
        controller.configure(view, id, focusStop, takesPresses, observesFocus, allowProgrammaticFocus, callbacks)
    }

    /** An input keeps touch-to-edit behavior but explicit false removes its idle D-pad stop. */
    @JvmStatic
    fun configureInput(view: View, focusable: Int, available: Boolean) {
        val input = view as? InputBox ?: return
        if (isTelevision(input)) input.configureTvFocusable(focusable, available)
    }

    /** Allows `ref.focus()` on a focusable(false) view without making it a normal D-pad stop. */
    @JvmStatic
    fun focusView(view: View): Boolean {
        if (!isTelevision(view)) return view.requestFocus()
        return controllers[view]?.focusProgrammatically(view) ?: view.requestFocus()
    }

    /** Blurs a non-input view and returns focus to the host container. */
    @JvmStatic
    fun blurView(view: View, host: View): Boolean {
        if (isTelevision(view)) controllers[view]?.blur(view) ?: view.clearFocus()
        else view.clearFocus()
        val container = host as? ViewGroup
        val oldPolicy = container?.descendantFocusability
        if (isTelevision(view) && container != null) {
            container.descendantFocusability = ViewGroup.FOCUS_BLOCK_DESCENDANTS
        }
        host.requestFocus()
        if (isTelevision(view) && container != null && oldPolicy != null) {
            container.descendantFocusability = oldPolicy
        }
        return true
    }

    /** Cancels a held activation when the host pauses or loses its window. */
    @JvmStatic
    fun cancelPressedIn(root: View) {
        visit(root) { view -> controllers[view]?.cancelActivation() }
    }

    /** Releases listeners and state before NSH destroys the host or deletes a node. */
    @JvmStatic
    fun releaseSubtree(root: View) {
        visit(root) { view ->
            controllers.remove(view)?.dispose(view, restoreFocusability = true)
        }
    }

    @JvmStatic
    fun release(view: View) {
        controllers.remove(view)?.dispose(view, restoreFocusability = true)
    }

    private fun visit(root: View, action: (View) -> Unit) {
        action(root)
        if (root is ViewGroup) {
            for (index in 0 until root.childCount) visit(root.getChildAt(index), action)
        }
    }

    private fun isTelevision(view: View): Boolean =
        (view.resources.configuration.uiMode and Configuration.UI_MODE_TYPE_MASK) ==
            Configuration.UI_MODE_TYPE_TELEVISION

    private class FocusController(
        private val originalFocusable: Boolean,
        private val originalFocusableInTouchMode: Boolean,
        private val originalFocusListener: View.OnFocusChangeListener?,
    ) {
        private var id = 0
        private var callbacks: DpadFocusCallbacks? = null
        private var focusStop = false
        private var takesPresses = false
        private var observesFocus = false
        private var allowProgrammaticFocus = true
        private var focused = false
        private var programmaticFocus = false
        private var activeKeyCode = KeyEvent.KEYCODE_UNKNOWN
        private var longPressed = false
        private var longPress: Runnable? = null
        private var attachListenerInstalled = false
        private var listenerInstalled = false
        private var keyListenerInstalled = false

        private val focusListener = View.OnFocusChangeListener { view, hasFocus ->
            originalFocusListener?.onFocusChange(view, hasFocus)
            if (!hasFocus) {
                cancelActivation()
                programmaticFocus = false
                applyFocusability(view)
            }
            updateFocus(hasFocus)
            if (!hasFocus && !hasPersistentListeners()) removeListeners(view)
        }
        private val keyListener = View.OnKeyListener { view, keyCode, event ->
            onKey(view, keyCode, event)
        }
        private val attachListener = object : View.OnAttachStateChangeListener {
            override fun onViewAttachedToWindow(view: View) {
                if (listenerInstalled) updateFocus(view.hasFocus())
            }

            override fun onViewDetachedFromWindow(view: View) {
                cancelActivation()
                updateFocus(false)
            }
        }

        fun configure(
            view: View,
            id: Int,
            focusStop: Boolean,
            takesPresses: Boolean,
            observesFocus: Boolean,
            allowProgrammaticFocus: Boolean,
            callbacks: DpadFocusCallbacks,
        ) {
            this.id = id
            this.callbacks = callbacks
            this.focusStop = focusStop
            this.takesPresses = takesPresses
            this.observesFocus = observesFocus
            this.allowProgrammaticFocus = allowProgrammaticFocus
            if (!allowProgrammaticFocus) programmaticFocus = false
            if (!takesPresses) cancelActivation()
            applyFocusability(view)
            if (hasPersistentListeners() || programmaticFocus) {
                installListeners(view)
                updateFocus(view.hasFocus())
            } else {
                cancelActivation()
                removeListeners(view)
                updateFocus(false)
            }
        }

        fun focusProgrammatically(view: View): Boolean {
            if (!allowProgrammaticFocus) return false
            programmaticFocus = !focusStop
            applyFocusability(view)
            if (programmaticFocus) installListeners(view)
            val focused = view.requestFocus()
            if (!focused) {
                programmaticFocus = false
                applyFocusability(view)
                if (!hasPersistentListeners()) removeListeners(view)
            }
            updateFocus(view.hasFocus())
            return focused
        }

        fun blur(view: View) {
            cancelActivation()
            view.clearFocus()
            programmaticFocus = false
            applyFocusability(view)
            updateFocus(false)
        }

        fun cancelActivation() {
            val pending = longPress
            longPress = null
            if (pending != null) listenerView?.removeCallbacks(pending)
            longPressed = false
            if (activeKeyCode == KeyEvent.KEYCODE_UNKNOWN) return
            activeKeyCode = KeyEvent.KEYCODE_UNKNOWN
            callbacks?.pressedChanged(id, false)
        }

        private var listenerView: View? = null

        fun dispose(view: View, restoreFocusability: Boolean) {
            listenerView = view
            cancelActivation()
            if (view.hasFocus()) view.clearFocus()
            updateFocus(false)
            view.onFocusChangeListener = originalFocusListener
            if (keyListenerInstalled) {
                view.setOnKeyListener(null)
                keyListenerInstalled = false
            }
            if (attachListenerInstalled) {
                view.removeOnAttachStateChangeListener(attachListener)
                attachListenerInstalled = false
            }
            listenerInstalled = false
            if (restoreFocusability) {
                view.isFocusable = originalFocusable
                view.isFocusableInTouchMode = originalFocusableInTouchMode
            }
            callbacks = null
            listenerView = null
        }

        private fun applyFocusability(view: View) {
            listenerView = view
            val shouldFocus = focusStop || programmaticFocus
            if (!shouldFocus && view.hasFocus()) view.clearFocus()
            view.isFocusable = shouldFocus
            view.isFocusableInTouchMode = false
        }

        private fun hasPersistentListeners(): Boolean = focusStop || takesPresses || observesFocus

        private fun installListeners(view: View) {
            listenerView = view
            view.onFocusChangeListener = focusListener
            if (takesPresses) {
                view.setOnKeyListener(keyListener)
                keyListenerInstalled = true
            } else if (keyListenerInstalled) {
                view.setOnKeyListener(null)
                keyListenerInstalled = false
            }
            if (!attachListenerInstalled) {
                view.addOnAttachStateChangeListener(attachListener)
                attachListenerInstalled = true
            }
            listenerInstalled = true
        }

        private fun removeListeners(view: View) {
            view.onFocusChangeListener = originalFocusListener
            if (keyListenerInstalled) {
                view.setOnKeyListener(null)
                keyListenerInstalled = false
            }
            if (attachListenerInstalled) {
                view.removeOnAttachStateChangeListener(attachListener)
                attachListenerInstalled = false
            }
            listenerInstalled = false
        }

        private fun updateFocus(hasFocus: Boolean) {
            if (focused == hasFocus) return
            focused = hasFocus
            callbacks?.focusChanged(id, hasFocus)
        }

        private fun onKey(view: View, keyCode: Int, event: KeyEvent): Boolean {
            if (!takesPresses) return false
            if (view is TextBox && view.hasLinks() && event.action == KeyEvent.ACTION_DOWN) {
                if (keyCode == KeyEvent.KEYCODE_DPAD_LEFT && view.moveKeyboardLink(-1)) return true
                if (keyCode == KeyEvent.KEYCODE_DPAD_RIGHT && view.moveKeyboardLink(1)) return true
            }
            if (!activationKey(keyCode)) return false
            if (event.action == KeyEvent.ACTION_DOWN) {
                if (!view.hasFocus() || !view.isShown || !view.isAttachedToWindow) return false
                if (event.repeatCount != 0 || activeKeyCode == keyCode) return true
                cancelActivation()
                if (event.isCanceled) return true
                activeKeyCode = keyCode
                callbacks?.pressedChanged(id, true)
                val delay = callbacks?.longPressDelay(id) ?: -1
                if (delay >= 0) {
                    val pending = Runnable {
                        longPress = null
                        if (activeKeyCode == keyCode && view.hasFocus() && view.isShown && view.isAttachedToWindow) {
                            longPressed = true
                            callbacks?.longPressed(id)
                        }
                    }
                    longPress = pending
                    view.postDelayed(pending, delay)
                }
                return true
            }
            if (event.action == KeyEvent.ACTION_UP) {
                if (activeKeyCode != keyCode) return true
                longPress?.let(view::removeCallbacks)
                longPress = null
                val wasLongPress = longPressed
                longPressed = false
                activeKeyCode = KeyEvent.KEYCODE_UNKNOWN
                callbacks?.pressedChanged(id, false)
                if (!wasLongPress && !event.isCanceled && view.hasFocus() && view.isShown) {
                    callbacks?.activate(id)
                }
                return true
            }
            return false
        }

        private fun activationKey(keyCode: Int): Boolean =
            keyCode == KeyEvent.KEYCODE_DPAD_CENTER ||
                keyCode == KeyEvent.KEYCODE_ENTER ||
                keyCode == KeyEvent.KEYCODE_SPACE
    }
}
