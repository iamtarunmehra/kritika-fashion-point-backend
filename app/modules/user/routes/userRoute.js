import express from "express";
import { createUser, loginUser, sendOtp, verifyOtp } from "../user.controller.js";

const userRoute = express.Router()

userRoute.post('/send-otp', sendOtp)
userRoute.post('/verify-otp', verifyOtp)
userRoute.post('/create-user', createUser)

userRoute.post('/login', loginUser)



export default userRoute