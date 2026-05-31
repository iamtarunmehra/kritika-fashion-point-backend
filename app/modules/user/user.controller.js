import {
    createUserService,
    loginUserService,
    sendOtpService,
    verifyOtpService
} from "./user.service.js";

export const createUser = async (req, res) => {
    try {
        const result = await createUserService(req);

        return res.status(result.code).json({
            status: result.status,
            code: result.code,
            message: result.message,
            data: result.data || null,
        });

    } catch (error) {
        console.error("Create User Error:", error);

        return res.status(500).json({
            status: false,
            code: 500,
            message: "Internal Server Error",
            data: null,
        });
    }
};

export const sendOtp = async (req, res) => {
    try {
        const result = await sendOtpService(req);

        return res.status(result.code).json({
            status: result.status,
            code: result.code,
            message: result.message,
            data: result.data || null,
        });

    } catch (error) {
        console.error("Send OTP Error:", error);

        return res.status(500).json({
            status: false,
            code: 500,
            message: "Failed to send OTP",
            data: null,
        });
    }
};

export const verifyOtp = async (req, res) => {
    try {
        const result = await verifyOtpService(req);

        return res.status(result.code).json({
            status: result.status,
            code: result.code,
            message: result.message,
            data: result.data || null,
        });

    } catch (error) {
        console.error("Verify OTP Error:", error);

        return res.status(500).json({
            status: false,
            code: 500,
            message: "OTP verification failed",
            data: null,
        });
    }
};


export const loginUser = async (req, res) => {
    try {
        const result = await loginUserService(req);

        return res.status(result.code).json(result);
    } catch (error) {
        return res.status(500).json({
            status: false,
            message: error.message,
        });
    }
};