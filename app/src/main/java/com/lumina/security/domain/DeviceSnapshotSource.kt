package com.lumina.security.domain

import com.lumina.security.core.model.DeviceSnapshot

fun interface DeviceSnapshotSource {
    fun read(): DeviceSnapshot
}
