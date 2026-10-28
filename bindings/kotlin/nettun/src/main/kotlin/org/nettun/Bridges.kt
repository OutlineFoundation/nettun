// Copyright 2026 The Outline Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package org.nettun

import android.util.Log
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch

/** nettun's `NETTUN_WOULD_BLOCK`: nothing to do yet, a wake will follow. */
internal const val WOULD_BLOCK = -11
internal const val READY_READ = 1
internal const val READY_WRITE = 2

/** Chunks in flight per direction; bounds memory and gives the peer backpressure. */
private const val CHUNKS = 16
private const val READ_CHUNK = 32 * 1024
private const val TAG = "nettun"

/**
 * Adapts a suspending [StreamConn] to nettun's non-blocking callbacks. A reader
 * coroutine fills `inbox`, which [read] drains without blocking; [write] fills
 * `outbox`, which a writer coroutine drains; every change of state wakes nettun.
 * Until the dial completes both report "would block".
 */
internal class StreamBridge(
    scope: CoroutineScope,
    private val wake: (Int) -> Unit,
    dial: suspend () -> StreamConn,
) {
    private val lock = Any()
    private var conn: StreamConn? = null
    private var failed = false
    private var closed = false
    private val inbox = Channel<ByteArray>(CHUNKS)
    private val outbox = Channel<ByteArray>(CHUNKS)
    private var pending: ByteArray? = null
    private var pendingOffset = 0

    private val job: Job = scope.launch {
        val c = try {
            dial()
        } catch (e: Throwable) {
            fail("dial", e)
            return@launch
        }
        val late = synchronized(lock) {
            if (!closed) conn = c
            closed
        }
        if (late) {
            c.close()
            return@launch
        }
        wake(READY_READ or READY_WRITE)
        val reader = launch {
            val buf = ByteArray(READ_CHUNK)
            try {
                while (true) {
                    val n = c.read(buf)
                    if (n <= 0) break
                    inbox.send(buf.copyOf(n))
                    wake(READY_READ)
                }
                inbox.close()
            } catch (e: Throwable) {
                if (!synchronized(lock) { closed }) Log.w(TAG, "stream read failed", e)
                inbox.close(e)
            }
            wake(READY_READ)
        }
        try {
            for (chunk in outbox) {
                c.write(chunk)
                wake(READY_WRITE)
            }
        } catch (e: Throwable) {
            fail("write", e)
        }
        reader.join()
    }

    private fun fail(what: String, e: Throwable) {
        val quiet = synchronized(lock) {
            val was = closed
            failed = true
            was
        }
        if (!quiet) Log.w(TAG, "stream $what failed", e)
        inbox.close(IllegalStateException("stream $what failed", e))
        outbox.close()
        wake(READY_READ or READY_WRITE)
    }

    /** nettun's `read_stream`: bytes, 0 at end of stream, -1 on failure, or [WOULD_BLOCK]. */
    fun read(buf: ByteArray): Int = synchronized(lock) {
        if (closed) return -1
        if (pending == null) {
            val r = inbox.tryReceive()
            when {
                r.isSuccess -> {
                    pending = r.getOrThrow()
                    pendingOffset = 0
                }
                r.isClosed -> return if (r.exceptionOrNull() != null || failed) -1 else 0
                else -> return if (failed) -1 else WOULD_BLOCK
            }
        }
        val p = pending!!
        val n = minOf(buf.size, p.size - pendingOffset)
        System.arraycopy(p, pendingOffset, buf, 0, n)
        pendingOffset += n
        if (pendingOffset == p.size) pending = null
        n
    }

    /** nettun's `write_stream`: queues the whole buffer, or [WOULD_BLOCK] when the outbox is full. */
    fun write(buf: ByteArray): Int {
        synchronized(lock) { if (closed || failed) return -1 }
        val r = outbox.trySend(buf)
        return when {
            r.isSuccess -> buf.size
            r.isClosed -> -1
            else -> WOULD_BLOCK
        }
    }

    fun close() {
        val c = synchronized(lock) {
            if (closed) return
            closed = true
            conn
        }
        outbox.close()
        job.cancel()
        c?.close()
    }
}

/** The datagram counterpart of [StreamBridge]. */
internal class PacketBridge(
    scope: CoroutineScope,
    private val wake: (Int) -> Unit,
    open: suspend () -> PacketConn,
) {
    private val lock = Any()
    private var conn: PacketConn? = null
    private var failed = false
    private var closed = false
    private val inbox = Channel<Pair<ByteArray, String>>(CHUNKS)
    private val outbox = Channel<Pair<ByteArray, String>>(CHUNKS)

    private val job: Job = scope.launch {
        val c = try {
            open()
        } catch (e: Throwable) {
            fail("open", e)
            return@launch
        }
        val late = synchronized(lock) {
            if (!closed) conn = c
            closed
        }
        if (late) {
            c.close()
            return@launch
        }
        wake(READY_READ or READY_WRITE)
        val reader = launch {
            val buf = ByteArray(65535)
            try {
                while (true) {
                    val (n, src) = c.recvFrom(buf)
                    inbox.send(buf.copyOf(n) to src)
                    wake(READY_READ)
                }
            } catch (e: Throwable) {
                if (!synchronized(lock) { closed }) Log.w(TAG, "packet receive failed", e)
                inbox.close(e)
                wake(READY_READ)
            }
        }
        try {
            for ((datagram, address) in outbox) {
                c.sendTo(datagram, address)
                wake(READY_WRITE)
            }
        } catch (e: Throwable) {
            fail("send", e)
        }
        reader.join()
    }

    private fun fail(what: String, e: Throwable) {
        val quiet = synchronized(lock) {
            val was = closed
            failed = true
            was
        }
        if (!quiet) Log.w(TAG, "packet $what failed", e)
        inbox.close(IllegalStateException("packet $what failed", e))
        outbox.close()
        wake(READY_READ or READY_WRITE)
    }

    /** nettun's `recv_packet_from`: a datagram (truncated to `buf`), -1 on failure, or [WOULD_BLOCK]. */
    fun recv(buf: ByteArray, addrOut: Array<String?>): Int {
        synchronized(lock) { if (closed) return -1 }
        val r = inbox.tryReceive()
        return when {
            r.isSuccess -> {
                val (datagram, src) = r.getOrThrow()
                val n = minOf(buf.size, datagram.size)
                System.arraycopy(datagram, 0, buf, 0, n)
                addrOut[0] = src
                n
            }
            r.isClosed -> -1
            else -> if (synchronized(lock) { failed }) -1 else WOULD_BLOCK
        }
    }

    /** nettun's `send_packet_to`: queues the datagram, or [WOULD_BLOCK] when the outbox is full. */
    fun send(buf: ByteArray, address: String): Int {
        synchronized(lock) { if (closed || failed) return -1 }
        val r = outbox.trySend(buf to address)
        return when {
            r.isSuccess -> buf.size
            r.isClosed -> -1
            else -> WOULD_BLOCK
        }
    }

    fun close() {
        val c = synchronized(lock) {
            if (closed) return
            closed = true
            conn
        }
        outbox.close()
        job.cancel()
        c?.close()
    }
}
