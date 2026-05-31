import { sendOtpMail, sendOtpMailForWebUser } from "../../config/nodemailer.js";
import pool from "../../config/pgDB.js";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";

export const otpStore = new Map();

export const createUserService = async (req) => {
    const {
        name,
        mobile,
        email,
        password,
    } = req.body;

    const otpData = otpStore.get(email);

    if (!otpData) {
        return {
            status: false,
            code: 403,
            message: "Please verify OTP first",
        };
    }

    if (!otpData.verified) {
        return {
            status: false,
            code: 403,
            message: "OTP verification pending",
        };
    }

    const existingUser = await pool.query(
        `
    SELECT email, mobile
    FROM web_user
    WHERE email = $1
    OR mobile = $2
    `,
        [email, mobile]
    );

    if (existingUser.rows.length > 0) {

        const user = existingUser.rows[0];

        if (user.email === email && user.mobile === mobile) {
            return {
                status: false,
                code: 409,
                message: "Email and Mobile already registered",
            };
        }

        if (user.email === email) {
            return {
                status: false,
                code: 409,
                message: "Email already registered",
            };
        }

        if (user.mobile === mobile) {
            return {
                status: false,
                code: 409,
                message: "Mobile number already registered",
            };
        }
    }

    if (existingUser.rows.length > 0) {
        return {
            status: false,
            code: 409,
            message: "User already exists",
        };
    }

    const hashedPassword =
        await bcrypt.hash(password, 10);

    const result = await pool.query(
        `
        INSERT INTO web_user
        (
            name,
            mobile,
            email,
            password,
            is_verified
        )
        VALUES
        (
            $1,$2,$3,$4,true
        )
        RETURNING *
        `,
        [
            name,
            mobile,
            email,
            hashedPassword,
        ]
    );

    // remove OTP after registration
    otpStore.delete(email);

    return {
        status: true,
        code: 201,
        message: "Registration Successful , Please Login To Continue",
        data: result.rows[0],
    };
};

export const sendOtpService = async (req) => {
    const { name, mobile, email } = req.body;

    if (!name || !mobile || !email) {
        return {
            status: false,
            code: 400,
            message: "All fields are required",
        };
    }

    const existingUser = await pool.query(
        `
        SELECT *
        FROM web_user
        WHERE email = $1
        OR mobile = $2
        `,
        [email, mobile]
    );

    if (existingUser.rows.length > 0) {
        return {
            status: false,
            code: 409,
            message: "User already exists",
        };
    }

    const otp = Math.floor(
        100000 + Math.random() * 900000
    ).toString();

    otpStore.set(email, {
        otp,
        name,
        mobile,
        verified: false,
        expiresAt: Date.now() + 10 * 60 * 1000,
    });

    await sendOtpMailForWebUser(email, otp);

    return {
        status: true,
        code: 200,
        message: "OTP sent successfully",
    };
};

export const verifyOtpService = async (req) => {
    const { email, otp } = req.body;

    if (!email || !otp) {
        return {
            status: false,
            code: 400,
            message: "Email and OTP are required",
        };
    }

    const otpData = otpStore.get(email);

    if (!otpData) {
        return {
            status: false,
            code: 404,
            message: "OTP not found",
        };
    }

    if (Date.now() > otpData.expiresAt) {
        otpStore.delete(email);

        return {
            status: false,
            code: 410,
            message: "OTP expired",
        };
    }

    if (otpData.otp !== otp) {
        return {
            status: false,
            code: 401,
            message: "Invalid OTP",
        };
    }

    otpData.verified = true;

    otpStore.set(email, otpData);

    return {
        status: true,
        code: 200,
        message: "OTP verified successfully",
    };
};

export const loginUserService = async (req) => {
    const { email, password } = req.body;

    if (!email || !password) {
        return {
            status: false,
            code: 400,
            message: "Email and password are required",
        };
    }

    const user = await pool.query(
        `
        SELECT *
        FROM web_user
        WHERE email = $1
        `,
        [email]
    );

    if (user.rows.length === 0) {
        return {
            status: false,
            code: 404,
            message: "User not found",
        };
    }

    const userData = user.rows[0];

    const isPasswordMatch = await bcrypt.compare(
        password,
        userData.password
    );

    if (!isPasswordMatch) {
        return {
            status: false,
            code: 401,
            message: "Invalid password",
        };
    }

    // Generate JWT Token
    const token = jwt.sign(
        {
            id: userData.id,
            email: userData.email,
            role: "user",
        },
        process.env.JWT_SECRET,
        {
            expiresIn: "7d",
        }
    );

    delete userData.password;

    return {
        status: true,
        code: 200,
        message: "Login successful",
        token,
        data: userData,
    };
};
