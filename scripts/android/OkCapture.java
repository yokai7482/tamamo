import android.os.Build;

import java.io.ByteArrayOutputStream;
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.util.Collections;
import java.util.List;

import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSession;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

import okhttp3.Dns;
import okhttp3.Handshake;
import okhttp3.MediaType;
import okhttp3.OkHttp;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.Response;
import okhttp3.internal.platform.Platform;

/**
 * Requests from an Android device to the capture server (scripts/device_capture.py),
 * run with app_process, without an APK (see scripts/android/build_okcap.sh):
 *
 *   adb shell CLASSPATH=/data/local/tmp/okcap.jar app_process /data/local/tmp \
 *       OkCapture [--urlconnection] [--ca /data/local/tmp/tamamo-ca.pem] https://tamamo-capture.test:8443
 *
 * Default: okhttp 4.12 with its defaults (it adds its own User-Agent, okhttp/4.12.0)
 * over the platform's TLS provider (Conscrypt), as an app that bundles okhttp does.
 * --urlconnection: the same requests with java.net.HttpURLConnection, the platform's
 * built-in com.android.okhttp.
 *
 * Like the URLSession client in apple_capture.sh: GET twice on one connection, a POST,
 * and after the server's idle close a GET on a new connection (a resumed ClientHello
 * if the client resumes). tamamo-capture.test resolves to 10.0.2.2, the host's
 * loopback seen from the emulator, so SNI carries the host name. The capture CA is
 * trusted through an SSLContext of the default provider. Prints one line per request:
 * the path, the status, then the protocol, TLS version and cipher, and the body.
 */
public class OkCapture {
    static final String HOST = "tamamo-capture.test";
    static final byte[] EMULATOR_HOST = {10, 0, 2, 2};

    public static void main(String[] args) throws Exception {
        boolean urlConnection = false;
        String ca = "/data/local/tmp/tamamo-ca.pem", base = "https://" + HOST + ":8443";
        for (int i = 0; i < args.length; i++) {
            if (args[i].equals("--urlconnection")) urlConnection = true;
            else if (args[i].equals("--ca")) ca = args[++i];
            else base = args[i];
        }
        KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
        ks.load(null, null);
        try (InputStream in = new FileInputStream(ca)) {
            ks.setCertificateEntry("tamamo-capture", CertificateFactory.getInstance("X.509").generateCertificate(in));
        }
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(ks);
        X509TrustManager tm = (X509TrustManager) tmf.getTrustManagers()[0];
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, new TrustManager[] {tm}, null);
        System.out.println("sdk " + Build.VERSION.SDK_INT + " (" + Build.VERSION.RELEASE + "), vm "
                + System.getProperty("java.vm.name") + ", TLS provider " + ctx.getProvider().getName());
        InetAddress target = InetAddress.getByAddress(HOST, EMULATOR_HOST);
        int failed = urlConnection ? urlConnection(base, ctx, target) : okhttp(base, ctx, tm, target);
        System.out.println(failed == 0 ? "ok" : failed + " failed");
        System.exit(failed == 0 ? 0 : 1);
    }

    // ---------------------------------------------------------------------------- okhttp

    static int okhttp(String base, SSLContext ctx, X509TrustManager tm, InetAddress target) throws Exception {
        OkHttpClient client = new OkHttpClient.Builder()
                .dns(new Dns() {  // no lambdas: android.jar has no LambdaMetafactory for javac
                    @Override
                    public List<InetAddress> lookup(String name) {
                        if (name.equalsIgnoreCase(HOST)) return Collections.singletonList(target);
                        throw new IllegalArgumentException("OkCapture only resolves " + HOST + ", not " + name);
                    }
                })
                .sslSocketFactory(ctx.getSocketFactory(), tm)
                .build();
        System.out.println("okhttp " + OkHttp.VERSION + ", platform " + Platform.Companion.get().getClass().getName());
        MediaType json = MediaType.get("application/json");
        int failed = 0;
        failed += call(client, new Request.Builder().url(base + "/urlsession?n=1").build());
        failed += call(client, new Request.Builder().url(base + "/urlsession?n=2").build());
        failed += call(client, new Request.Builder().url(base + "/api/post")
                .post(RequestBody.create("{\"a\":1}", json)).build());
        Thread.sleep(6000);
        failed += call(client, new Request.Builder().url(base + "/urlsession?n=3").build());
        return failed;
    }

    static int call(OkHttpClient client, Request req) {
        String path = req.url().encodedPath() + (req.url().encodedQuery() != null ? "?" + req.url().encodedQuery() : "");
        try (Response resp = client.newCall(req).execute()) {
            String body = resp.body() != null ? resp.body().string() : "";
            Handshake hs = resp.handshake();
            System.out.println(path + " " + resp.code() + " " + resp.protocol()
                    + (hs != null ? " " + hs.tlsVersion() + " " + hs.cipherSuite() : "") + " " + body);
            return resp.code() == 200 ? 0 : 1;
        } catch (Exception e) {
            System.out.println(path + " -1 " + e);
            return 1;
        }
    }

    // ----------------------------------------------------------------- HttpURLConnection

    static int urlConnection(String base, SSLContext ctx, InetAddress target) throws Exception {
        HttpsURLConnection.setDefaultSSLSocketFactory(ctx.getSocketFactory());
        if (!pinHost(target)) {
            // No way to map the name: connect to the address instead (no SNI then), and
            // check the certificate against the name.
            System.out.println("cannot map " + HOST + ", connecting to 10.0.2.2");
            base = base.replace("://" + HOST, "://10.0.2.2");
            HostnameVerifier verifier = HttpsURLConnection.getDefaultHostnameVerifier();
            HttpsURLConnection.setDefaultHostnameVerifier(new HostnameVerifier() {
                @Override
                public boolean verify(String name, SSLSession session) {
                    return verifier.verify(HOST, session);
                }
            });
        }
        int failed = 0;
        failed += fetch(base, "/urlsession?n=1", null, target);
        failed += fetch(base, "/urlsession?n=2", null, target);
        failed += fetch(base, "/api/post", "{\"a\":1}", target);
        Thread.sleep(6000);
        failed += fetch(base, "/urlsession?n=3", null, target);
        return failed;
    }

    static int fetch(String base, String path, String post, InetAddress target) {
        try {
            pinHost(target);  // the address cache keeps entries for 2 s only
            HttpURLConnection c = (HttpURLConnection) new URL(base + path).openConnection();
            if (post != null) {
                c.setRequestMethod("POST");
                c.setDoOutput(true);
                c.setRequestProperty("Content-Type", "application/json");
                try (OutputStream out = c.getOutputStream()) {
                    out.write(post.getBytes(StandardCharsets.UTF_8));
                }
            }
            int code = c.getResponseCode();
            String body = read(code < 400 ? c.getInputStream() : c.getErrorStream());
            String suite = c instanceof HttpsURLConnection ? " " + ((HttpsURLConnection) c).getCipherSuite() : "";
            System.out.println(path + " " + code + suite + " " + body);
            return code == 200 ? 0 : 1;  // no disconnect(): the next request reuses the connection
        } catch (Exception e) {
            System.out.println(path + " -1 " + e);
            return 1;
        }
    }

    /** Put HOST into libcore's address cache (java.net.InetAddress.getAllByName looks
     *  there first), since HttpURLConnection has no DNS hook. app_process does not
     *  enforce the hidden API restrictions, so reflection reaches the private cache. */
    static boolean pinHost(InetAddress target) {
        for (String cls : new String[] {"java.net.Inet6AddressImpl", "java.net.InetAddress"}) {
            try {
                Field f = Class.forName(cls).getDeclaredField("addressCache");
                f.setAccessible(true);
                Object cache = f.get(null);
                for (Method m : cache.getClass().getDeclaredMethods()) {
                    Class<?>[] p = m.getParameterTypes();
                    if (m.getName().equals("put") && p.length == 3 && p[0] == String.class && p[1] == int.class
                            && p[2].isArray()) {
                        m.setAccessible(true);
                        m.invoke(cache, HOST, 0 /* NETID_UNSET */, new InetAddress[] {target});
                        return true;
                    }
                }
            } catch (ReflectiveOperationException | RuntimeException e) {
                // try the next place
            }
        }
        return false;
    }

    static String read(InputStream in) throws Exception {
        if (in == null) return "";
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        byte[] b = new byte[8192];
        for (int n; (n = in.read(b)) > 0; ) buf.write(b, 0, n);
        in.close();
        return new String(buf.toByteArray(), StandardCharsets.UTF_8);
    }
}
