/*
 * This library is part of OpenCms -
 * the Open Source Content Management System
 *
 * Copyright (c) Alkacon Software GmbH & Co. KG (https://www.alkacon.com)
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 * Lesser General Public License for more details.
 *
 * For further information about Alkacon Software, please see the
 * company website: https://www.alkacon.com
 *
 * For further information about OpenCms, please see the
 * project website: https://www.opencms.org
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
 */

package org.opencms.security;

import java.io.File;
import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;

/** Enforces the Helios per-file limit while Vaadin streams an upload. */
public final class CmsUploadOutputStream extends FilterOutputStream {

    private final Path destination;
    private final Path temporary;
    private long remaining = CmsHeliosSecurity.get().maxUploadBytes();
    private boolean closed;

    /** Stage file imports so a rejected upload preserves the previous package. */
    public CmsUploadOutputStream(File file)
    throws IOException {

        this(
            file.toPath().toAbsolutePath(),
            Files.createTempFile(file.toPath().toAbsolutePath().getParent(), ".upload-", ".tmp"));
    }

    public CmsUploadOutputStream(OutputStream output) {

        super(output);
        destination = null;
        temporary = null;
    }

    private CmsUploadOutputStream(Path target, Path staged)
    throws IOException {

        super(Files.newOutputStream(staged));
        destination = target;
        temporary = staged;
    }

    @Override
    public void close() throws IOException {

        if (closed) {
            return;
        }
        closed = true;
        try {
            super.close();
            if ((temporary != null) && (remaining >= 0)) {
                Files.move(temporary, destination, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            if (temporary != null) {
                Files.deleteIfExists(temporary);
            }
        }
    }

    @Override
    public void write(byte[] buffer, int offset, int length) throws IOException {

        java.util.Objects.checkFromIndexSize(offset, length, buffer.length);
        if (closed) {
            throw new IOException("Upload stream is closed");
        }
        try {
            if (length > remaining) {
                throw new IOException("File exceeds the configured upload limit");
            }
            out.write(buffer, offset, length);
            remaining -= length;
        } catch (IOException e) {
            remaining = -1;
            close();
            throw e;
        }
    }

    @Override
    public void write(int value) throws IOException {

        write(new byte[] {(byte)value}, 0, 1);
    }
}
