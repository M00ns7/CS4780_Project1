// Part 3: Cracking SDES 
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

public class CrackingSDES {

    // cascii mapping
    static final String CASCII =
            " ABCDEFGHIJKLMNOPQRSTUVWXYZ,?:.'";

    public static void main(String[] args) throws Exception {
        // question 1
        String plaintext = "CRYPTOGRAPHY";
        String rawKey = "0111001101";

        byte[] key = toBytes(rawKey);

        // convert plaintext using correct 5-bit cascii
        StringBuilder cascii = new StringBuilder();

        for (int i = 0; i < plaintext.length(); i++) {
            char letter = plaintext.charAt(i);
            int value = CASCII.indexOf(letter);

            if (value < 0) {
                throw new IllegalArgumentException(
                        "Invalid CASCII character: " + letter);
            }

            // least significant bit first
            for (int bit = 0; bit < 5; bit++) {
                cascii.append((value >> bit) & 1);
            }
        }

        int originalLength = cascii.length();

        // pad to a multiple of 8
        while (cascii.length() % 8 != 0) {
            cascii.append("0");
        }

        StringBuilder ciphertext = new StringBuilder();

        for (int i = 0; i < cascii.length(); i += 8) {
            String block = cascii.substring(i, i + 8);

            byte[] encrypted =
                    SDES.Encrypt(key, toBytes(block));

            ciphertext.append(toBinary(encrypted));
        }

        //  question 1
        StringBuilder verification = new StringBuilder();

        for (int i = 0; i < ciphertext.length(); i += 8) {
            String block = ciphertext.substring(i, i + 8);

            byte[] decrypted =
                    SDES.Decrypt(key, toBytes(block));

            verification.append(toBinary(decrypted));
        }

        String verifiedText = decodeCASCII(
                verification.substring(0, originalLength));

        if (!plaintext.equals(verifiedText)) {
            throw new IllegalStateException(
                    "Question 1 verification failed.");
        }

        System.out.println("Question 1 SDES encoding:");
        System.out.println(ciphertext);

        // question 2
        Path msgPath = Path.of("msg1.txt");

        if (!Files.exists(msgPath)) {
            Path fallback = Path.of("..", "msg1.txt");

            if (Files.exists(fallback)) {
                msgPath = fallback;
            } else {
                msgPath = Path.of(
                        "..", "CS4780_Project1", "msg1.txt");
            }
        }

        if (!Files.exists(msgPath)) {
            throw new IllegalArgumentException(
                    "error: cannot find msg1.txt.");
        }

        String cipher = Files.readString(msgPath)
                .replaceAll("\\s+", "");

        if (!cipher.matches("[01]+")) {
            throw new IllegalArgumentException(
                    "Ciphertext must contain only 0 and 1.");
        }

        if (cipher.length() % 8 != 0) {
            throw new IllegalArgumentException(
                    "Ciphertext length must be divisible by 8.");
        }

        List<KeyResult> results = new ArrayList<>();

        // try all 1024 possible 10 bit raw keys
        for (int i = 0; i < 1024; i++) {

            String possibleKey = String.format(
                    "%10s", Integer.toBinaryString(i))
                    .replace(' ', '0');

            byte[] testKey = toBytes(possibleKey);
            StringBuilder decryptedBits = new StringBuilder();

            for (int j = 0; j < cipher.length(); j += 8) {
                String block = cipher.substring(j, j + 8);

                byte[] decrypted = SDES.Decrypt(
                        testKey, toBytes(block));

                String binary = toBinary(decrypted);

                if (binary.length() != 8) {
                    throw new IllegalStateException(
                            "Decryption must return 8 bits.");
                }

                decryptedBits.append(binary);
            }

            // decode using correct 5 bit cascii
            String message =
                    decodeCASCII(decryptedBits.toString());

            int score = scoreMessage(message);

            results.add(new KeyResult(
                    possibleKey, message, score));
        }

        // sort by english readability
        results.sort(
                Comparator.comparingInt(
                        (KeyResult r) -> r.score).reversed());

        KeyResult best = results.get(0);

        System.out.println("\nQuestion 2:");
        System.out.println("Decrypted message: " + best.message);
        System.out.println("Key: " + best.key);
    }

    // store candidate results
    static class KeyResult {
        String key;
        String message;
        int score;

        KeyResult(String key, String message, int score) {
            this.key = key;
            this.message = message;
            this.score = score;
        }
    }

    // convert binary string into byte array
    public static byte[] toBytes(String binary) {
        byte[] result = new byte[binary.length()];

        for (int i = 0; i < binary.length(); i++) {
            result[i] = (byte) (binary.charAt(i) - '0');
        }

        return result;
    }

    // convert byte array into binary string
    public static String toBinary(byte[] bits) {
        StringBuilder result = new StringBuilder();

        for (byte bit : bits) {
            if (bit != 0 && bit != 1) {
                throw new IllegalArgumentException(
                        "Expected binary bit: " + bit);
            }

            result.append(bit);
        }

        return result.toString();
    }

    //5-bit cascii decoding
    public static String decodeCASCII(String bits) {
        StringBuilder result = new StringBuilder();

        for (int i = 0; i + 5 <= bits.length(); i += 5) {

            int value = 0;

            // leastsignificant bit first
            for (int j = 0; j < 5; j++) {
                int bit = bits.charAt(i + j) - '0';
                value += bit << j;
            }

            result.append(CASCII.charAt(value));
        }

        return result.toString();
    }

    // score messages based on english readability
    public static int scoreMessage(String message) {
        int score = 0;

        String text = " " + message.toUpperCase() + " ";

        String[] words = {
            " THE ", " AND ", " OF ", " TO ",
            " IN ", " IS ", " THAT ", " FOR ",
            " WITH ", " YOU ", " THIS ", " ARE ",
            " HAVE ", " BE ", " NOT ", " IT ",
            " WAS ", " WERE ", " FROM ", " BY ",
            " ON ", " A ", " AN ", " OR ",
            " BUT ", " CAN ", " THEY ", " THEIR ",
            " WHICH ", " WHEN ", " WHAT ",
            " THERE ", " WOULD ", " SHOULD "
        };

        for (String word : words) {
            int index = 0;

            while ((index = text.indexOf(word, index)) != -1) {
                score += 100;
                index += word.length();
            }
        }

        String[] patterns = {
            "TH", "HE", "IN", "ER", "AN",
            "RE", "ON", "AT", "EN", "ND",
            "ING", "TION", "ED", "OU",
            "EA", "ST", "OR", "TE",
            "ENT", "THE", "AND"
        };

        for (String pattern : patterns) {
            int index = 0;

            while ((index = text.indexOf(pattern, index)) != -1) {
                score += 5;
                index += pattern.length();
            }
        }

        String commonLetters = "ETAOINSHRDLU";

        for (int i = 0; i < message.length(); i++) {
            char c = message.charAt(i);

            if (commonLetters.indexOf(c) >= 0) {
                score += 2;
            }

            if (c == ' ') {
                score += 5;
            }

            if (c == '?' || c == ':') {
                score -= 10;
            }

            if (c == '.') {
                score -= 3;
            }
        }

        //  common word endings
        String[] endings = {
            "ING ", "ED ", "LY ",
            "TION ", "MENT ", "NESS "
        };

        for (String ending : endings) {
            int index = 0;

            while ((index = text.indexOf(ending, index)) != -1) {
                score += 15;
                index += ending.length();
            }
        }

        return score;
    }
}
