package com.security.utils;

import java.util.Random;

public class OtpGeneratorUtils {
    public static Long generateOtp() {
        return new Random().nextLong(100_100, 999_999);
    }
}
