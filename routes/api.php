<?php

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Password;

use App\Http\Controllers\Api\AuthController;

/*
|--------------------------------------------------------------------------
| PUBLIC ROUTES
|--------------------------------------------------------------------------
*/

// register
Route::post('/register', [AuthController::class, 'register']);

// login with throttle protection
Route::post('/login', [AuthController::class, 'login'])
    ->middleware('throttle:5,1');

// forgot password
Route::post('/forgot-password', function (Request $request) {

    $request->validate([
        'email' => 'required|email'
    ]);

    $status = Password::sendResetLink(
        $request->only('email')
    );

    return $status === Password::RESET_LINK_SENT
        ? response()->json([
            'message' => __($status)
        ])
        : response()->json([
            'message' => __($status)
        ], 400);
});

/*
|--------------------------------------------------------------------------
| AUTHENTICATED ROUTES
|--------------------------------------------------------------------------
*/

Route::middleware('auth:sanctum')->group(function () {

    // logout
    Route::post('/logout', [AuthController::class, 'logout']);

    // profile
    Route::get('/profile', function (Request $request) {

        return response()->json([
            'user' => $request->user(),
            'roles' => $request->user()->getRoleNames()
        ]);

    });

});

/*
|--------------------------------------------------------------------------
| ADMIN ROUTES
|--------------------------------------------------------------------------
*/

Route::middleware([
    'auth:sanctum',
    'role:admin'
])->group(function () {

    Route::get('/admin-dashboard', function () {

        return response()->json([
            'message' => 'Welcome Admin'
        ]);

    });

    Route::get('/users', function () {

        return \App\Models\User::all();

    });

});