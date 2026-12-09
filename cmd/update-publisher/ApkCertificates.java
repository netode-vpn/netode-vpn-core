import com.android.apksig.ApkVerifier;
import java.io.File;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.util.HexFormat;
import java.util.List;

class ApkCertificates {
    public static void main(String[] args) throws Exception {
        ApkVerifier.Result result = new ApkVerifier.Builder(new File(args[0]))
            .setMinCheckedPlatformVersion(Integer.parseInt(args[1])).build().verify();
        List<X509Certificate> signers = result.getSignerCertificates();
        if (!result.isVerified() || signers.size() != 1 ||
            !(result.isVerifiedUsingV2Scheme() || result.isVerifiedUsingV3Scheme()
              || result.isVerifiedUsingV31Scheme())) {
            throw new IllegalArgumentException("APK signature verification failed");
        }
        var lineage = result.getSigningCertificateLineage();
        List<X509Certificate> certificates = lineage == null ? signers : lineage.getCertificatesInLineage();
        if (certificates.isEmpty() || !certificates.get(certificates.size() - 1).equals(signers.get(0))) {
            throw new IllegalArgumentException("Invalid APK signing lineage");
        }
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        for (X509Certificate certificate : certificates) {
            System.out.println(HexFormat.of().formatHex(sha256.digest(certificate.getEncoded())));
        }
    }
}
