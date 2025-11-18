<?php
require_once '../config/config.php';

if (!isset($_SESSION['receptionist_id']) || ($_SESSION['user_type'] ?? '') !== 'receptionist') {
    $redirectParam = urlencode($_SERVER['REQUEST_URI'] ?? 'patients.php');
    header('Location: login.php?redirect=' . $redirectParam);
    exit();
}

$receptionist_name = $_SESSION['receptionist_name'] ?? 'Receptionist';
$errors = [];
$patients = [];
$appointments_by_patient = [];
$has_registered_by_column = false;
$registration_success = '';
$credential_hint = '';

$form_values = [
    'name' => '',
    'email' => '',
    'gender' => '',
    'national_id' => '',
    'date_of_birth' => '',
    'phone' => '',
    'address' => '',
    'allergy' => '',
];

try {
    $column_stmt = $pdo->query("SHOW COLUMNS FROM patients LIKE 'registered_by_receptionist_id'");
    $has_registered_by_column = $column_stmt !== false && $column_stmt->fetch(PDO::FETCH_ASSOC) !== false;
} catch (PDOException $e) {
    // Older database schemas might not have the optional column. We'll simply skip it.
    $has_registered_by_column = false;
}

function generatePlaceholderEmailForOfflinePatient(PDO $pdo): string
{
    do {
        $placeholder = 'offline+' . bin2hex(random_bytes(4)) . '@example.local';
        $stmt = $pdo->prepare('SELECT 1 FROM patients WHERE email = ? LIMIT 1');
        $stmt->execute([$placeholder]);
    } while ($stmt->fetchColumn());

    return $placeholder;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['register_offline'])) {
    if (!validateCSRFToken($_POST['csrf_token'] ?? '')) {
        $errors[] = 'Invalid security token. Please try again.';
    } else {
        $form_values['name']         = sanitizeInput($_POST['name'] ?? '');
        $form_values['email']        = sanitizeInput($_POST['email'] ?? '');
        $form_values['gender']       = sanitizeInput($_POST['gender'] ?? '');
        $form_values['national_id']  = sanitizeInput($_POST['national_id'] ?? '');
        $form_values['date_of_birth'] = trim($_POST['date_of_birth'] ?? '');
        $form_values['phone']        = sanitizeInput($_POST['phone'] ?? '');
        $form_values['address']      = sanitizeInput($_POST['address'] ?? '');
        $form_values['allergy']      = sanitizeInput($_POST['allergy'] ?? '');

        $generated_password = bin2hex(random_bytes(6));
        $used_placeholder_email = false;

        if ($form_values['name'] === '') {
            $errors[] = 'Full name is required for offline registration.';
        }

        if ($form_values['email'] === '') {
            $used_placeholder_email = true;
            $form_values['email'] = generatePlaceholderEmailForOfflinePatient($pdo);
        } elseif (!isValidEmail($form_values['email'])) {
            $errors[] = 'Please provide a valid email address or leave it blank for offline patients.';
        }

        if ($form_values['gender'] === '' || !in_array($form_values['gender'], getGenderOptions())) {
            $errors[] = 'Please select a valid gender.';
        }

        if ($form_values['national_id'] === '') {
            $errors[] = 'National ID is required.';
        } elseif (!isValidNationalId($form_values['national_id'])) {
            $errors[] = 'National ID must be exactly 10 digits.';
        }

        $date_of_birth = null;
        if ($form_values['date_of_birth'] === '') {
            $errors[] = 'Date of birth is required.';
        } else {
            $dt = DateTime::createFromFormat('Y-m-d', $form_values['date_of_birth']);
            $dt_errors = DateTime::getLastErrors();
            if (!$dt || !empty($dt_errors['warning_count']) || !empty($dt_errors['error_count'])) {
                $errors[] = 'Please enter a valid date of birth (YYYY-MM-DD).';
            } else {
                $today = new DateTime('today');
                if ($dt > $today) {
                    $errors[] = 'Date of birth cannot be in the future.';
                } elseif ((int) $dt->diff($today)->y > 120) {
                    $errors[] = 'Date of birth must result in an age between 0 and 120.';
                } else {
                    $date_of_birth = $dt->format('Y-m-d');
                }
            }
        }

        if ($form_values['phone'] === '') {
            $errors[] = 'Valid phone number is required.';
        }

        if ($form_values['address'] === '') {
            $errors[] = 'Address is required.';
        }

        if (!empty($form_values['allergy']) && mb_strlen($form_values['allergy']) > 2000) {
            $errors[] = 'Allergy notes must be 2000 characters or fewer.';
        }

        if (empty($errors)) {
            try {
                $stmt = $pdo->prepare('SELECT id FROM patients WHERE email = ?');
                $stmt->execute([$form_values['email']]);
                if ($stmt->fetch()) {
                    $errors[] = 'Email address is already registered.';
                }
            } catch (PDOException $e) {
                $errors[] = 'Unable to verify email uniqueness at this time.';
            }
        }

        if (empty($errors) && patientNationalIdExists($pdo, $form_values['national_id'])) {
            $errors[] = 'A patient with this national ID already exists.';
        }

        if (empty($errors)) {
            try {
                $columns = ['name', 'email', 'password', 'gender', 'national_id', 'date_of_birth', 'phone', 'address', 'allergy'];
                $values = [
                    $form_values['name'],
                    $form_values['email'],
                    hashPassword($generated_password),
                    $form_values['gender'],
                    $form_values['national_id'],
                    $date_of_birth,
                    $form_values['phone'],
                    $form_values['address'],
                    $form_values['allergy'],
                ];

                if ($has_registered_by_column) {
                    $columns[] = 'registered_by_receptionist_id';
                    $values[] = (int) $_SESSION['receptionist_id'];
                }

                $placeholderSql = implode(', ', array_fill(0, count($columns), '?'));
                $sql = 'INSERT INTO patients (' . implode(', ', $columns) . ') VALUES (' . $placeholderSql . ')';

                $stmt = $pdo->prepare($sql);
                $stmt->execute($values);

                $registration_success = 'Offline patient registered successfully.';
                if ($used_placeholder_email) {
                    $credential_hint = 'Placeholder account created. Login email: ' . htmlspecialchars($form_values['email']) .
                        ' | Temporary password: ' . htmlspecialchars($generated_password);
                } else {
                    $credential_hint = 'Temporary password generated: ' . htmlspecialchars($generated_password) .
                        '. Share these credentials with the patient if they need portal access.';
                }

                $form_values = [
                    'name' => '',
                    'email' => '',
                    'gender' => '',
                    'national_id' => '',
                    'date_of_birth' => '',
                    'phone' => '',
                    'address' => '',
                    'allergy' => '',
                ];
            } catch (PDOException $e) {
                $errors[] = 'Failed to register offline patient. Please try again.';
            }
        }
    }
}

$csrf_token = generateCSRFToken();

try {
$registered_by_select = $has_registered_by_column
        ? ', p.registered_by_receptionist_id, reg.name AS registered_by_name'
        : ', NULL AS registered_by_receptionist_id, NULL AS registered_by_name';
    $registered_by_join = $has_registered_by_column
        ? ' LEFT JOIN receptionists reg ON p.registered_by_receptionist_id = reg.id'
        : '';

    $sql = "
        SELECT
            p.id,
            p.name,
            p.email,
            p.phone,
            p.gender,
            p.date_of_birth,
            p.address,
            p.allergy,
            p.created_at,
            COALESCE(stats.total_appointments, 0) AS total_appointments,
            COALESCE(stats.upcoming_appointments, 0) AS upcoming_appointments
            $registered_by_select
        FROM patients p
        $registered_by_join
        LEFT JOIN (
            SELECT
                patient_id,
                COUNT(*) AS total_appointments,
                SUM(CASE
                    WHEN appointment_date >= CURDATE()
                         AND status IN ('Pending', 'Confirmed') THEN 1
                    ELSE 0
                END) AS upcoming_appointments
            FROM appointments
            GROUP BY patient_id
        ) stats ON stats.patient_id = p.id
        ORDER BY p.created_at DESC
    ";

    $stmt = $pdo->prepare($sql);
    $stmt->execute();
    $patients = $stmt->fetchAll(PDO::FETCH_ASSOC);
} catch (PDOException $e) {
    $errors[] = 'Failed to load patient records.';
}

try {
    $stmt = $pdo->prepare('
        SELECT
            a.id,
            a.patient_id,
            a.appointment_date,
            a.appointment_time,
            a.status,
            a.notes,
            d.name AS doctor_name,
            COALESCE(spec.name, "Not specified") AS specialization
        FROM appointments a
        LEFT JOIN doctors d ON a.doctor_id = d.id
        LEFT JOIN specializations spec ON d.specialization_id = spec.id
        ORDER BY a.appointment_date DESC, a.appointment_time DESC
    ');
    $stmt->execute();
    $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);

    foreach ($rows as $row) {
        $pid = (int) $row['patient_id'];
        if (!isset($appointments_by_patient[$pid])) {
            $appointments_by_patient[$pid] = [];
        }
        $appointments_by_patient[$pid][] = $row;
    }
} catch (PDOException $e) {
    $errors[] = 'Failed to load appointment details.';
}

$total_patients = count($patients);
$total_appointments = 0;
$total_upcoming = 0;

foreach ($patients as $index => $patient) {
    $patients[$index]['total_appointments'] = (int) ($patient['total_appointments'] ?? 0);
    $patients[$index]['upcoming_appointments'] = (int) ($patient['upcoming_appointments'] ?? 0);

    if (array_key_exists('registered_by_receptionist_id', $patient)) {
        $patients[$index]['registered_by_receptionist_id'] = $patient['registered_by_receptionist_id'] !== null
            ? (int) $patient['registered_by_receptionist_id']
            : null;
    }

    $total_appointments += $patients[$index]['total_appointments'];
    $total_upcoming += $patients[$index]['upcoming_appointments'];
}

function getStatusClass(string $status): string
{
    switch (strtolower($status)) {
        case 'pending':
            return 'status-badge status-pending';
        case 'confirmed':
            return 'status-badge status-confirmed';
        case 'completed':
            return 'status-badge status-completed';
        case 'cancelled':
            return 'status-badge status-cancelled';
        case 'rejected':
            return 'status-badge status-rejected';
        default:
            return 'status-badge';
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Patients - <?php echo APP_NAME; ?></title>
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
<link href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.0.0/css/all.min.css" rel="stylesheet">
<style>
:root {
  --primary:#42A5F5;
  --primary-dark:#1976D2;
  --secondary:#81C784;
  --accent:#FFB74D;
  --bg:#E5E7EB;
  --text:#212121;
  --muted:#6b7280;
  --card-shadow:0 6px 24px rgba(0,0,0,.06);
}
body {
  background:var(--bg);
  color:var(--text);
  font-family:system-ui,-apple-system,Segoe UI,Roboto,Ubuntu,'Helvetica Neue',Arial;
}
.navbar{background:linear-gradient(135deg,#42A5F5,#1976D2)!important;box-shadow:0 2px 10px rgba(0,0,0,.1)}
.navbar-brand{font-weight:700;font-size:1.5rem;color:#fff!important}
.navbar-nav .nav-link{color:#fff!important;font-weight:500;margin:0 10px;transition:.3s}
.navbar-nav .nav-link:hover{color:#81C784!important}
.page-title {font-weight:800;color:var(--primary);margin:1rem 0 1.25rem;}
.summary-card {border:none;border-radius:16px;box-shadow:var(--card-shadow);padding:1.6rem 1.4rem;background:#fff;height:100%;}
.summary-icon {
  font-size:2rem;
  margin-bottom:.75rem;
  color:var(--primary);
}
.summary-value {
  font-weight:700;
  font-size:1.9rem;
}
.summary-label {
  font-size:.9rem;
  color:var(--muted);
  margin:0;
}
.patient-accordion .accordion-item {
  border:none;
  border-radius:18px;
  margin-bottom:1.2rem;
  overflow:hidden;
  box-shadow:var(--card-shadow);
}
.patient-accordion .accordion-button {
  background:#fff;
  font-weight:600;
  padding:1.25rem 1.5rem;
  gap:1rem;
}
.patient-accordion .accordion-button:not(.collapsed) {
  color:var(--primary);
  box-shadow:inset 0 -1px 0 rgba(0,0,0,0.05);
}
.patient-meta {
  color:var(--muted);
  font-size:.9rem;
}
.info-chip {
  display:inline-flex;
  align-items:center;
  background:#eef2ff;
  color:#1d4ed8;
  border-radius:999px;
  padding:.35rem .75rem;
  margin-right:.4rem;
  font-size:.8rem;
  font-weight:600;
}
.section-title {
  font-weight:700;
  color:var(--primary-dark);
  margin-bottom:.75rem;
}
.detail-card {
  background:#f8fafc;
  border-radius:14px;
  padding:1rem 1.25rem;
  height:100%;
}
.detail-card h6 {
  font-weight:700;
  color:#0f172a;
  margin-bottom:.75rem;
}
.detail-list {
  list-style:none;
  padding:0;
  margin:0;
}
.detail-list li {
  display:flex;
  justify-content:space-between;
  align-items:flex-start;
  padding:.35rem 0;
  font-size:.95rem;
}
.detail-list span.label {
  color:var(--muted);
}
.detail-list span.value {
  flex:1;
  text-align:right;
  color:var(--text);
  word-break:break-word;
}
.status-badge {
  padding:.35rem .6rem;
  border-radius:999px;
  font-size:.8rem;
  font-weight:700;
  display:inline-flex;
  align-items:center;
  gap:.35rem;
}
.status-pending { background:#fff3cd; color:#7a5d00; }
.status-confirmed { background:#e8f5e9; color:#1b5e20; }
.status-completed { background:#e0f2fe; color:#0c4a6e; }
.status-cancelled { background:#fee2e2; color:#991b1b; }
.status-rejected { background:#fdecec; color:#b91c1c; }
.table thead th {
  border-bottom:1px solid #e5e7eb;
  font-weight:700;
}
.table tbody td {
  vertical-align:middle;
}
.badge-pill {
  border-radius:999px;
  padding:.35rem .6rem;
  font-weight:600;
}
.empty-state {
  background:#fff;
  border-radius:18px;
  padding:2.5rem 1.5rem;
  text-align:center;
  color:var(--muted);
  box-shadow:var(--card-shadow);
}
</style>
</head>
<body>
<nav class="navbar navbar-expand-lg navbar-dark">
  <div class="container">
    <a class="navbar-brand" href="dashboard.php"><i class="fas fa-hospital-alt me-2"></i><?php echo APP_NAME; ?></a>
    <button class="navbar-toggler" type="button" data-bs-toggle="collapse" data-bs-target="#navbarNav">
      <span class="navbar-toggler-icon"></span>
    </button>
    <div class="collapse navbar-collapse" id="navbarNav">
      <ul class="navbar-nav me-auto">
        <li class="nav-item"><a class="nav-link" href="dashboard.php"><i class="fas fa-tachometer-alt me-1"></i>Dashboard</a></li>
        <li class="nav-item"><a class="nav-link" href="appointments.php"><i class="fas fa-calendar-check me-1"></i>Appointments</a></li>
        <li class="nav-item"><a class="nav-link active" href="patients.php"><i class="fas fa-users me-1"></i>Patients</a></li>
        <li class="nav-item"><a class="nav-link" href="profile.php"><i class="fas fa-user me-1"></i>Profile</a></li>
      </ul>
      <ul class="navbar-nav">
        <li class="nav-item dropdown">
          <a class="nav-link dropdown-toggle" href="#" data-bs-toggle="dropdown">
            <i class="fas fa-user-circle me-1"></i><?php echo htmlspecialchars($receptionist_name); ?>
          </a>
          <ul class="dropdown-menu">
            <li><a class="dropdown-item" href="profile.php"><i class="fas fa-user me-2"></i>Profile</a></li>
            <li><hr class="dropdown-divider"></li>
            <li><a class="dropdown-item" href="logout.php"><i class="fas fa-sign-out-alt me-2"></i>Logout</a></li>
          </ul>
        </li>
      </ul>
    </div>
  </div>
</nav>

<div class="container mt-3 mb-5">
  <h1 class="page-title"><i class="fas fa-users me-2"></i>Registered Patients</h1>
  <p class="text-muted">Overview of patient profiles along with their appointment history.</p>

  <?php if ($registration_success): ?>
    <div class="alert alert-success">
      <i class="fas fa-check-circle me-2"></i><?php echo htmlspecialchars($registration_success); ?>
    </div>
  <?php endif; ?>

  <?php if ($credential_hint): ?>
    <div class="alert alert-info">
      <i class="fas fa-info-circle me-2"></i><?php echo $credential_hint; ?>
    </div>
  <?php endif; ?>

  <?php if (!empty($errors)): ?>
    <div class="alert alert-danger">
      <i class="fas fa-exclamation-triangle me-2"></i>
      <ul class="mb-0">
        <?php foreach ($errors as $error): ?>
          <li><?php echo htmlspecialchars($error); ?></li>
        <?php endforeach; ?>
      </ul>
    </div>
  <?php endif; ?>

  <div class="card mb-4" id="offline-registration">
    <div class="card-body">
      <div class="d-flex justify-content-between align-items-center mb-3 flex-wrap gap-2">
        <div>
          <h5 class="mb-1"><i class="fas fa-user-plus me-2"></i>Register Offline Patient</h5>
          <p class="text-muted mb-0">Quickly add walk-in patients without requiring portal access.</p>
        </div>
        <span class="badge bg-primary-subtle text-primary"><i class="fas fa-shield-alt me-1"></i>Receptionist managed</span>
      </div>
      <form method="POST" class="row g-3">
        <input type="hidden" name="csrf_token" value="<?php echo htmlspecialchars($csrf_token); ?>">
        <input type="hidden" name="register_offline" value="1">
        <div class="col-md-6">
          <label class="form-label fw-semibold">Full Name</label>
          <input type="text" name="name" class="form-control" value="<?php echo htmlspecialchars($form_values['name']); ?>" required>
        </div>
        <div class="col-md-6">
          <label class="form-label fw-semibold">Email <span class="text-muted">(optional)</span></label>
          <input type="email" name="email" class="form-control" value="<?php echo htmlspecialchars($form_values['email']); ?>" placeholder="Leave blank for offline patients">
        </div>
        <div class="col-md-4">
          <label class="form-label fw-semibold">Gender</label>
          <select name="gender" class="form-select" required>
            <option value="">Select gender</option>
            <?php foreach (getGenderOptions() as $gender): ?>
              <option value="<?php echo htmlspecialchars($gender); ?>" <?php echo $form_values['gender'] === $gender ? 'selected' : ''; ?>><?php echo htmlspecialchars($gender); ?></option>
            <?php endforeach; ?>
          </select>
        </div>
        <div class="col-md-4">
          <label class="form-label fw-semibold">National ID</label>
          <input type="text" name="national_id" class="form-control" value="<?php echo htmlspecialchars($form_values['national_id']); ?>" maxlength="10" required>
        </div>
        <div class="col-md-4">
          <label class="form-label fw-semibold">Date of Birth</label>
          <input type="date" name="date_of_birth" class="form-control" value="<?php echo htmlspecialchars($form_values['date_of_birth']); ?>" required>
        </div>
        <div class="col-md-6">
          <label class="form-label fw-semibold">Phone</label>
          <input type="text" name="phone" class="form-control" value="<?php echo htmlspecialchars($form_values['phone']); ?>" required>
        </div>
        <div class="col-md-6">
          <label class="form-label fw-semibold">Address</label>
          <input type="text" name="address" class="form-control" value="<?php echo htmlspecialchars($form_values['address']); ?>" required>
        </div>
        <div class="col-12">
          <label class="form-label fw-semibold">Allergy Notes <span class="text-muted">(optional)</span></label>
          <textarea name="allergy" rows="2" class="form-control" placeholder="Add any known allergies or leave blank."><?php echo htmlspecialchars($form_values['allergy']); ?></textarea>
        </div>
        <div class="col-12 d-flex justify-content-end">
          <button type="submit" class="btn btn-primary"><i class="fas fa-save me-2"></i>Register Offline Patient</button>
        </div>
      </form>
    </div>
  </div>

  <div class="row g-3 mb-4">
    <div class="col-md-4">
      <div class="summary-card text-center">
        <div class="summary-icon"><i class="fas fa-users"></i></div>
        <div class="summary-value"><?php echo number_format($total_patients); ?></div>
        <p class="summary-label">Total Registered Patients</p>
      </div>
    </div>
    <div class="col-md-4">
      <div class="summary-card text-center">
        <div class="summary-icon" style="color:var(--secondary);"><i class="fas fa-calendar-alt"></i></div>
        <div class="summary-value"><?php echo number_format($total_appointments); ?></div>
        <p class="summary-label">Total Appointments</p>
      </div>
    </div>
    <div class="col-md-4">
      <div class="summary-card text-center">
        <div class="summary-icon" style="color:var(--accent);"><i class="fas fa-bell"></i></div>
        <div class="summary-value"><?php echo number_format($total_upcoming); ?></div>
        <p class="summary-label">Upcoming Visits</p>
      </div>
    </div>
  </div>

  <?php if (empty($patients)): ?>
    <div class="empty-state">
      <i class="fas fa-clipboard-list fa-2x mb-3"></i>
      <h5 class="fw-bold">No patients registered yet</h5>
      <p class="mb-0">New patient registrations will appear here once patients sign up.</p>
    </div>
  <?php else: ?>
    <div class="patient-accordion accordion" id="patientsAccordion">
      <?php foreach ($patients as $idx => $patient): ?>
        <?php
          $patient_id = (int) $patient['id'];
          $patient_appointments = $appointments_by_patient[$patient_id] ?? [];
          $has_allergy = !empty($patient['allergy']);
          $age = !empty($patient['date_of_birth']) ? calculateAge($patient['date_of_birth']) : null;
        ?>
        <div class="accordion-item">
          <h2 class="accordion-header" id="heading-<?php echo $patient_id; ?>">
            <button class="accordion-button <?php echo $idx === 0 ? '' : 'collapsed'; ?>" type="button" data-bs-toggle="collapse" data-bs-target="#collapse-<?php echo $patient_id; ?>" aria-expanded="<?php echo $idx === 0 ? 'true' : 'false'; ?>" aria-controls="collapse-<?php echo $patient_id; ?>">
              <div class="w-100">
                <div class="d-flex flex-wrap justify-content-between align-items-center mb-2 gap-2">
                  <span class="h5 mb-0"><?php echo htmlspecialchars($patient['name']); ?></span>
                          <i class="fas fa-envelope me-1"></i><?php echo htmlspecialchars($patient['email']); ?>
                  <span class="mx-2">•</span>
                  <i class="fas fa-phone me-1"></i><?php echo htmlspecialchars($patient['phone']); ?>
                  <span class="mx-2">•</span>
                  Registered <?php echo !empty($patient['created_at']) ? formatDateTime($patient['created_at'], 'M d, Y') : 'N/A'; ?>
                  <span class="mx-2">•</span>
                  <i class="fas fa-id-badge me-1"></i>
                  <?php if (!empty($patient['registered_by_name'])): ?>
                    Registered by <?php echo htmlspecialchars($patient['registered_by_name']); ?>
                  <?php elseif (!empty($patient['registered_by_receptionist_id'])): ?>
                    Registered by receptionist #<?php echo (int) $patient['registered_by_receptionist_id']; ?>
                  <?php else: ?>
                    Self-registration
                  <?php endif; ?>
                </div>
              </div>
           
          </h2>
          <div id="collapse-<?php echo $patient_id; ?>" class="accordion-collapse collapse <?php echo $idx === 0 ? 'show' : ''; ?>" aria-labelledby="heading-<?php echo $patient_id; ?>" data-bs-parent="#patientsAccordion">
            <div class="accordion-body bg-white">
              <div class="row g-3 mb-4">
                <div class="col-md-6">
                  <div class="detail-card h-100">
                    <h6><i class="fas fa-id-card me-2"></i>Personal Information</h6>
                    <ul class="detail-list">
                      <li><span class="label">Gender</span><span><?php echo htmlspecialchars($patient['gender']); ?></span></li>
                      <li><span class="label">Date of Birth</span><span><?php echo !empty($patient['date_of_birth']) ? formatDate($patient['date_of_birth']) : 'Not provided'; ?></span></li>
                      <li><span class="label">Age</span><span><?php echo $age !== null ? $age . ' years' : '—'; ?></span></li>
                      
                    </ul>
                  </div>
                </div>
                <div class="col-md-6">
                  <div class="detail-card h-100">
                    <h6><i class="fas fa-location-dot me-2"></i>Contact & Health</h6>
                    <ul class="detail-list">
                      <li><span class="label">Phone</span><span><?php echo htmlspecialchars($patient['phone']); ?></span></li>
                      <li><span class="label">Email</span><span><?php echo htmlspecialchars($patient['email']); ?></span></li>
                      <li><span class="label">Address</span><span class="value"><?php echo htmlspecialchars($patient['address']); ?></span></li>
                      <li><span class="label">Allergy</span><span class="value"><?php echo $has_allergy ? htmlspecialchars($patient['allergy']) : 'None reported'; ?></span></li>
                    </ul>
                  </div>
                </div>
              </div>

              <h5 class="section-title"><i class="fas fa-calendar-check me-2"></i>Appointment History</h5>
              <?php if (empty($patient_appointments)): ?>
                <div class="alert alert-light border"><i class="fas fa-info-circle me-2"></i>No appointments found for this patient.</div>
              <?php else: ?>
                <div class="table-responsive">
                  <table class="table align-middle">
                    <thead>
                      <tr>
                        <th scope="col">Date</th>
                        <th scope="col">Time</th>
                        <th scope="col">Doctor</th>
                        <th scope="col">Status</th>
                        <th scope="col">Notes</th>
                      </tr>
                    </thead>
                    <tbody>
                      <?php foreach ($patient_appointments as $appointment): ?>
                        <tr>
                          <td><?php echo !empty($appointment['appointment_date']) ? formatDate($appointment['appointment_date']) : '—'; ?></td>
                          <td><?php echo !empty($appointment['appointment_time']) ? formatTime($appointment['appointment_time']) : '—'; ?></td>
                          <td>
                            <?php echo htmlspecialchars($appointment['doctor_name'] ?? 'Unknown Doctor'); ?>
                            <?php if (!empty($appointment['specialization'])): ?>
                              <span class="badge rounded-pill text-bg-light ms-2"><?php echo htmlspecialchars($appointment['specialization']); ?></span>
                            <?php endif; ?>
                          </td>
                          <td>
                            <span class="<?php echo getStatusClass($appointment['status'] ?? ''); ?>">
                              <i class="fas fa-circle"></i><?php echo htmlspecialchars($appointment['status']); ?>
                            </span>
                          </td>
                          <td class="text-muted" style="max-width:220px;">
                            <?php echo !empty($appointment['notes']) ? nl2br(htmlspecialchars($appointment['notes'])) : '<span class="text-muted">—</span>'; ?>
                          </td>
                        </tr>
                      <?php endforeach; ?>
                    </tbody>
                  </table>
                </div>
              <?php endif; ?>
            </div>
          </div>
        </div>
      <?php endforeach; ?>
    </div>
  <?php endif; ?>
</div>

<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js"></script>
</body>
</html>