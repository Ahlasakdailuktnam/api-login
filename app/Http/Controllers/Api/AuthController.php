<?php

namespace App\Http\Controllers\Api;

use App\Http\Controllers\Controller;
use Illuminate\Http\Request;
use App\Models\User;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Log;
use Illuminate\Validation\ValidationException;

class AuthController extends Controller
{
    // REGISTER
    public function register(Request $request)
    {
        $validated = $request->validate([
            'name' => 'required|string|max:255',
            'email' => 'required|email|unique:users',
            'password' => 'required|min:8|confirmed',
        ]);

        $user = User::create([
            'name' => strip_tags($validated['name']),
            'email' => $validated['email'],
            'password' => bcrypt($validated['password']),
        ]);

        // assign default role
        $user->assignRole('user');

        // send email verification
        $user->sendEmailVerificationNotification();

        return response()->json([
            'message' => 'User registered successfully. Please verify your email.'
        ], 201);
    }

    // LOGIN
    public function login(Request $request)
    {
        $request->validate([
            'email' => 'required|email',
            'password' => 'required'
        ]);

        $user = User::where('email', $request->email)->first();

        // check user and password
        if (!$user || !Hash::check($request->password, $user->password)) {

            // failed login log
            Log::warning('Failed login attempt', [
                'email' => $request->email,
                'ip' => $request->ip()
            ]);

            throw ValidationException::withMessages([
                'email' => ['Invalid credentials']
            ]);
        }

        // check email verification
        if (!$user->hasVerifiedEmail()) {

            return response()->json([
                'message' => 'Please verify your email first.'
            ], 403);
        }

        // create sanctum token
        $token = $user->createToken('api-token')->plainTextToken;

        // success login log
        Log::info('User login success', [
            'user_id' => $user->id,
            'ip' => $request->ip()
        ]);

        return response()->json([
            'token' => $token,
            'user' => [
                'id' => $user->id,
                'name' => $user->name,
                'email' => $user->email,
                'roles' => $user->getRoleNames()
            ]
        ]);
    }

    // LOGOUT
    public function logout(Request $request)
    {
        $request->user()->tokens()->delete();

        return response()->json([
            'message' => 'Logged out successfully'
        ]);
    }
}