package gov.phila.mule;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.mule.runtime.api.lifecycle.Initialisable;
import org.mule.runtime.api.lifecycle.InitialisationException;

/**
 * Writes a private key held in a property (RTF only supports secrets as
 * properties / env vars) to a file at app startup, so connectors that only
 * accept a key file path (e.g. SFTP identityFile) can use it.
 *
 * Accepts either a PEM value (starts with "-----BEGIN") or a base64-encoded
 * PEM. If the PEM arrives with its newlines flattened, they are restored.
 */
public class KeyFileWriter implements Initialisable {

    private static final Pattern PEM = Pattern.compile(
            "(-----BEGIN [A-Z0-9 ]+-----)(.*?)(-----END [A-Z0-9 ]+-----)", Pattern.DOTALL);

    // Recorded so the debug endpoint can report what happened without
    // needing the path or key passed in.
    private static volatile String writtenPath;
    private static volatile String inputFormat;
    private static volatile boolean repairedNewlines;

    private String key;
    private String path;

    public void setKey(String key) { this.key = key; }
    public void setPath(String path) { this.path = path; }

    @Override
    public void initialise() throws InitialisationException {
        try {
            if (key == null || key.isBlank()) {
                throw new IllegalArgumentException("key property is empty");
            }
            byte[] pem = toPem(key.trim());

            Path p = Paths.get(path);
            Files.createDirectories(p.getParent());
            Files.write(p, pem, StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING,
                    StandardOpenOption.WRITE);
            try {
                Files.setPosixFilePermissions(p, PosixFilePermissions.fromString("rw-------"));
            } catch (UnsupportedOperationException ignored) {
                // Non-POSIX filesystem; nothing to do.
            }
            writtenPath = p.toString();
        } catch (Exception e) {
            throw new InitialisationException(e, this);
        }
    }

    private static byte[] toPem(String value) {
        String text;
        if (value.startsWith("-----BEGIN")) {
            inputFormat = "pem";
            text = value;
        } else {
            inputFormat = "base64";
            text = new String(Base64.getMimeDecoder().decode(value), StandardCharsets.UTF_8).trim();
        }

        // Literal "\n" sequences (escaped somewhere along the way).
        if (!text.contains("\n") && text.contains("\\n")) {
            text = text.replace("\\n", "\n");
            repairedNewlines = true;
        }

        // Newlines flattened to spaces: rebuild header / body / footer.
        if (!text.contains("\n")) {
            Matcher m = PEM.matcher(text);
            if (!m.matches()) {
                throw new IllegalArgumentException("key is not a PEM block (no BEGIN/END markers)");
            }
            String body = m.group(2).replaceAll("\\s+", "");
            // OpenSSH format wraps at 70 columns, classic PEM at 64.
            int width = m.group(1).contains("OPENSSH") ? 70 : 64;
            StringBuilder sb = new StringBuilder(m.group(1)).append('\n');
            for (int i = 0; i < body.length(); i += width) {
                sb.append(body, i, Math.min(body.length(), i + width)).append('\n');
            }
            text = sb.append(m.group(3)).toString();
            repairedNewlines = true;
        }

        // Some parsers require a trailing newline.
        return (text.trim() + "\n").getBytes(StandardCharsets.UTF_8);
    }

    /**
     * Non-sensitive summary of the written key file, for the debug endpoint.
     * Never returns key material: only the BEGIN/END marker lines.
     */
    public static Map<String, Object> status() {
        Map<String, Object> s = new LinkedHashMap<>();
        s.put("writerRan", writtenPath != null);
        if (writtenPath == null) {
            return s;
        }
        Path p = Paths.get(writtenPath);
        s.put("path", writtenPath);
        s.put("inputFormat", inputFormat);
        s.put("repairedNewlines", repairedNewlines);
        s.put("exists", Files.exists(p));
        try {
            List<String> lines = Files.readAllLines(p, StandardCharsets.UTF_8);
            s.put("sizeBytes", Files.size(p));
            s.put("lineCount", lines.size());
            s.put("firstLine", markerOrRedacted(lines.isEmpty() ? "" : lines.get(0)));
            s.put("lastLine", markerOrRedacted(lines.isEmpty() ? "" : lines.get(lines.size() - 1)));
            try {
                s.put("permissions", PosixFilePermissions.toString(Files.getPosixFilePermissions(p)));
            } catch (UnsupportedOperationException ignored) {
                s.put("permissions", "n/a");
            }
            s.putAll(publicKeyInfo(lines));
        } catch (Exception e) {
            s.put("error", e.getClass().getSimpleName() + ": " + e.getMessage());
        }
        return s;
    }

    private static String markerOrRedacted(String line) {
        return line.startsWith("-----") ? line : "<redacted, not a PEM marker>";
    }

    private static final byte[] OPENSSH_MAGIC = "openssh-key-v1\0".getBytes(StandardCharsets.US_ASCII);

    /**
     * Public (non-secret) facts about an OpenSSH-format key: type, whether it is
     * passphrase-encrypted, and the SHA256 fingerprint of the public key, which
     * matches `ssh-keygen -lf` and can be compared with the server's authorized key.
     * These all come from the file's unencrypted header; the private part is never parsed.
     */
    private static Map<String, Object> publicKeyInfo(List<String> lines) {
        Map<String, Object> info = new LinkedHashMap<>();
        if (lines.isEmpty() || !lines.get(0).contains("OPENSSH PRIVATE KEY")) {
            info.put("keyType", "not OpenSSH format; fingerprint not computed");
            return info;
        }
        try {
            String body = String.join("", lines.subList(1, lines.size() - 1));
            java.nio.ByteBuffer buf = java.nio.ByteBuffer.wrap(Base64.getMimeDecoder().decode(body));
            byte[] magic = new byte[OPENSSH_MAGIC.length];
            buf.get(magic);
            if (!java.util.Arrays.equals(magic, OPENSSH_MAGIC)) {
                info.put("keyType", "unrecognised OpenSSH header");
                return info;
            }
            String cipher = new String(readString(buf), StandardCharsets.US_ASCII);
            readString(buf); // kdf name
            readString(buf); // kdf options
            int keyCount = buf.getInt();
            byte[] publicBlob = readString(buf);
            String keyType = new String(readString(java.nio.ByteBuffer.wrap(publicBlob)), StandardCharsets.US_ASCII);
            byte[] sha = java.security.MessageDigest.getInstance("SHA-256").digest(publicBlob);

            info.put("keyType", keyType);
            info.put("encrypted", !"none".equals(cipher));
            info.put("keyCount", keyCount);
            info.put("publicKeyFingerprint", "SHA256:" + Base64.getEncoder().withoutPadding().encodeToString(sha));
        } catch (Exception e) {
            info.put("keyInfoError", e.getClass().getSimpleName() + ": " + e.getMessage());
        }
        return info;
    }

    private static byte[] readString(java.nio.ByteBuffer buf) {
        byte[] b = new byte[buf.getInt()];
        buf.get(b);
        return b;
    }
}
