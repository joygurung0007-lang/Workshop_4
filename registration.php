<?php
session_start();

// --- Configuration ---
$usersFile = __DIR__ . DIRECTORY_SEPARATOR . 'users.json';

// Ensure CSRF token exists
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

$errors = [];
$successMessage = '';
$name = '';
$email = '';

function validate_password_strength($pwd) {
    // At least 8 chars, one upper, one lower, one digit, one special
    $length   = strlen($pwd) >= 8;
    $upper    = preg_match('/[A-Z]/', $pwd);
    $lower    = preg_match('/[a-z]/', $pwd);
    $digit    = preg_match('/\d/', $pwd);
    $special  = preg_match('/[^A-Za-z0-9]/', $pwd);
    return $length && $upper && $lower && $digit && $special;
}

function load_users($path) {
    // Create the file if it doesn't exist
    if (!file_exists($path)) {
        file_put_contents($path, "[]", LOCK_EX);
    }
    $contents = file_get_contents($path);
    if ($contents === false || trim($contents) === '') {
        return [];
    }
    $decoded = json_decode($contents, true);
    if (!is_array($decoded)) {
        return [];
    }
    return $decoded;
}

function save_users_atomic($path, $users) {
    $json = json_encode($users, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
    if ($json === false) {
        throw new RuntimeException('Failed to encode JSON.');
    }
    // Write atomically
    $tmp = $path . '.tmp';
    if (file_put_contents($tmp, $json, LOCK_EX) === false) {
        throw new RuntimeException('Failed to write temp file.');
    }
    if (!rename($tmp, $path)) {
        throw new RuntimeException('Failed to replace users.json.');
    }
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // CSRF check
    if (!isset($_POST['csrf_token']) || !hash_equals($_SESSION['csrf_token'], $_POST['csrf_token'])) {
        $errors['form'] = 'Invalid form submission. Please reload and try again.';
    } else {
        $name = trim($_POST['name'] ?? '');
        $email = trim($_POST['email'] ?? '');
        $password = $_POST['password'] ?? '';
        $confirm = $_POST['confirm_password'] ?? '';

        // Validation
        if ($name === '') {
            $errors['name'] = 'Name is required.';
        }

        if ($email === '' || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
            $errors['email'] = 'A valid email address is required.';
        }

        if ($password === '') {
            $errors['password'] = 'Password is required.';
        } elseif (!validate_password_strength($password)) {
            $errors['password'] = 'Password must be at least 8 characters and include upper, lower, number, and special character.';
        }

        if ($confirm === '') {
            $errors['confirm_password'] = 'Please confirm your password.';
        } elseif ($password !== $confirm) {
            $errors['confirm_password'] = 'Passwords do not match.';
        }

        if (!$errors) {
            try {
                $users = load_users($usersFile);

                // Check duplicate email
                foreach ($users as $u) {
                    if (isset($u['email']) && strcasecmp($u['email'], $email) === 0) {
                        $errors['email'] = 'An account with this email already exists.';
                        break;
                    }
                }

                if (!$errors) {
                    $hashed = password_hash($password, PASSWORD_DEFAULT);
                    $newUser = [
                        'name' => $name,
                        'email' => $email,
                        'password' => $hashed,
                        'registered_at' => date('c'),
                    ];

                    $users[] = $newUser;
                    save_users_atomic($usersFile, $users);

                    $successMessage = 'Registration successful! You can now log in.';
                    // Reset form values
                    $name = '';
                    $email = '';
                    // Regenerate CSRF token after successful submission
                    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
                }
            } catch (Throwable $e) {
                $errors['form'] = 'A server error occurred while saving your data. Please try again later.';
            }
        }
    }
}
?>
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>User Registration</title>
  <link rel="stylesheet" href="assets/style.css" />
</head>
<body>
  <main class="container">
    <h1>User Registration</h1>

    <?php if (!empty($successMessage)): ?>
      <div class="alert success"><?php echo htmlspecialchars($successMessage); ?></div>
    <?php endif; ?>

    <?php if (!empty($errors['form'])): ?>
      <div class="alert error"><?php echo htmlspecialchars($errors['form']); ?></div>
    <?php endif; ?>

    <form method="post" action="" novalidate class="card">
      <input type="hidden" name="csrf_token" value="<?php echo htmlspecialchars($_SESSION['csrf_token']); ?>" />

      <div class="field">
        <label for="name">Name</label>
        <input type="text" id="name" name="name" value="<?php echo htmlspecialchars($name); ?>" required />
        <?php if (!empty($errors['name'])): ?><small class="error"><?php echo htmlspecialchars($errors['name']); ?></small><?php endif; ?>
      </div>

      <div class="field">
        <label for="email">Email</label>
        <input type="email" id="email" name="email" value="<?php echo htmlspecialchars($email); ?>" required />
        <?php if (!empty($errors['email'])): ?><small class="error"><?php echo htmlspecialchars($errors['email']); ?></small><?php endif; ?>
      </div>

      <div class="field">
        <label for="password">Password</label>
        <input type="password" id="password" name="password" required />
        <?php if (!empty($errors['password'])): ?><small class="error"><?php echo htmlspecialchars($errors['password']); ?></small><?php endif; ?>
      </div>

      <div class="field">
        <label for="confirm_password">Confirm Password</label>
        <input type="password" id="confirm_password" name="confirm_password" required />
        <?php if (!empty($errors['confirm_password'])): ?><small class="error"><?php echo htmlspecialchars($errors['confirm_password']); ?></small><?php endif; ?>
      </div>

      <button type="submit" class="btn">Register</button>
    </form>

  </main>
</body>
</html>
