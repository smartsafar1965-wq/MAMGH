import express from 'express';
import cors from 'cors';
import session from 'express-session';
import bcrypt from 'bcryptjs';
import path from 'path';
import { fileURLToPath } from 'url';
import { db, initializeDatabase } from './db.js';
import { seedDatabase } from './seed.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
const PORT = process.env.PORT || 3001;
const NODE_ENV = process.env.NODE_ENV || 'development';

// Configure CORS for both local and remote deployment
const corsOptions = {
  origin: NODE_ENV === 'production' 
    ? process.env.CORS_ORIGIN?.split(',') || true
    : true,
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization']
};

initializeDatabase();
seedDatabase();

app.use(cors(corsOptions));
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true }));
app.use(session({
  secret: process.env.SESSION_SECRET || 'mamgh-elms-secret-key-change-me',
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: NODE_ENV === 'production',
    sameSite: 'lax',
    maxAge: 60 * 60 * 1000
  }
}));

// Serve static frontend files from dist directory (production build)
const distPath = path.join(__dirname, '..', 'dist');
app.use(express.static(distPath));

// API routes start with /api
app.get('/api/health', (_req, res) => {
  res.json({ ok: true, status: 'healthy' });
});

function getCurrentUser(req) {
  return req.session?.user || null;
}

function requireAuth(req, res, next) {
  if (!req.session?.user) {
    return res.status(401).json({ message: 'Authentication required.' });
  }
  next();
}

function requireRole(requiredRoles) {
  return (req, res, next) => {
    const user = getCurrentUser(req);
    if (!user) return res.status(401).json({ message: 'Authentication required.' });
    if (!requiredRoles.includes(user.role)) {
      return res.status(403).json({ message: 'Access denied.' });
    }
    next();
  };
}

app.post('/api/login', (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) {
    return res.status(400).json({ message: 'Employee/User ID and password are required.' });
  }

  const user = db.prepare('SELECT * FROM users WHERE username = ? AND is_active = 1').get(username.toLowerCase());
  if (!user) {
    return res.status(401).json({ message: 'Invalid username or password.' });
  }

  const ok = bcrypt.compareSync(password, user.password_hash);
  if (!ok) {
    return res.status(401).json({ message: 'Invalid username or password.' });
  }

  const employee = db.prepare('SELECT * FROM employees WHERE employee_id = ?').get(user.employee_id);
  if (!employee || employee.active !== 1) {
    return res.status(403).json({ message: 'Account is inactive.' });
  }

  const sessionUser = {
    id: user.id,
    employeeId: employee.employee_id,
    name: employee.full_name,
    role: user.role,
    departmentId: employee.department_id,
    positionId: employee.position_id,
    email: employee.email,
    phone: employee.phone
  };

  req.session.user = sessionUser;
  db.prepare('UPDATE users SET last_login = ? WHERE id = ?').run(new Date().toISOString(), user.id);
  db.prepare('INSERT INTO audit_logs (user_name, action, module, record_id, old_value, new_value, ip_address, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
    .run(employee.full_name, 'login', 'auth', employee.employee_id, '{}', '{"status":"logged_in"}', req.ip || 'unknown', new Date().toISOString());

  res.json({
    message: 'Login successful.',
    user: sessionUser,
    roles: { employee: 'employee', hr_manager: 'hr_manager', management: 'management' }
  });
});

app.post('/api/logout', requireAuth, (req, res) => {
  const user = getCurrentUser(req);
  db.prepare('INSERT INTO audit_logs (user_name, action, module, record_id, old_value, new_value, ip_address, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
    .run(user.name, 'logout', 'auth', user.employeeId, '{}', '{"status":"logged_out"}', req.ip || 'unknown', new Date().toISOString());
  req.session.destroy(() => res.json({ message: 'Logged out successfully.' }));
});

app.get('/api/session', (req, res) => {
  const user = getCurrentUser(req);
  res.json({ user: user || null });
});

app.get('/api/dashboard', requireAuth, (req, res) => {
  const user = getCurrentUser(req);
  const employee = db.prepare('SELECT * FROM employees WHERE employee_id = ?').get(user.employeeId);
  const department = db.prepare('SELECT name FROM departments WHERE id = ?').get(employee.department_id);
  const position = db.prepare('SELECT name FROM positions WHERE id = ?').get(employee.position_id);
  const balance = db.prepare('SELECT * FROM leave_balances WHERE employee_id = ?').get(user.employeeId);

  const baseStats = {
    employeeName: employee.full_name,
    employeeId: employee.employee_id,
    department: department?.name || 'N/A',
    position: position?.name || 'N/A',
    availableBalance: balance?.remaining_balance || 0,
    pendingApplications: db.prepare('SELECT COUNT(*) as count FROM leave_applications WHERE employee_id = ? AND status IN (\'Submitted\',\'HR Review\',\'Management Approval\')').get(user.employeeId).count,
    approvedApplications: db.prepare('SELECT COUNT(*) as count FROM leave_applications WHERE employee_id = ? AND status = \'Approved\'').get(user.employeeId).count,
    rejectedApplications: db.prepare('SELECT COUNT(*) as count FROM leave_applications WHERE employee_id = ? AND status = \'Rejected\'').get(user.employeeId).count,
    recentActivity: db.prepare('SELECT * FROM audit_logs WHERE user_name = ? ORDER BY created_at DESC LIMIT 5').all(employee.full_name)
  };

  if (user.role === 'hr_manager') {
    baseStats.pendingApplications = db.prepare('SELECT COUNT(*) as count FROM leave_applications WHERE status IN (\'Submitted\',\'HR Review\',\'Management Approval\')').get().count;
    baseStats.approvedApplications = db.prepare('SELECT COUNT(*) as count FROM leave_applications WHERE status = \'Approved\'').get().count;
    baseStats.rejectedApplications = db.prepare('SELECT COUNT(*) as count FROM leave_applications WHERE status = \'Rejected\'').get().count;
  }

  if (user.role === 'management') {
    baseStats.pendingApplications = db.prepare('SELECT COUNT(*) as count FROM leave_applications WHERE status IN (\'Submitted\',\'HR Review\',\'Management Approval\')').get().count;
    baseStats.approvedApplications = db.prepare('SELECT COUNT(*) as count FROM leave_applications WHERE status = \'Approved\'').get().count;
  }

  res.json({ user, employee, stats: baseStats });
});

app.get('/api/employees', requireAuth, (req, res) => {
  const employees = db.prepare(`
    SELECT e.*, d.name as department_name, p.name as position_name
    FROM employees e
    LEFT JOIN departments d ON d.id = e.department_id
    LEFT JOIN positions p ON p.id = e.position_id
    ORDER BY e.full_name ASC
  `).all();
  res.json({ employees });
});

app.get('/api/leave-types', requireAuth, (req, res) => {
  const rows = db.prepare('SELECT * FROM leave_types WHERE active = 1 ORDER BY name ASC').all();
  res.json({ leaveTypes: rows });
});

app.get('/api/leave-applications', requireAuth, (req, res) => {
  const user = getCurrentUser(req);
  let rows = db.prepare(`
    SELECT l.*, e.full_name, e.employee_id, t.name as leave_type_name
    FROM leave_applications l
    LEFT JOIN employees e ON e.employee_id = l.employee_id
    LEFT JOIN leave_types t ON t.id = l.leave_type_id
    ORDER BY l.created_at DESC
  `).all();

  if (user.role === 'employee') {
    rows = rows.filter((row) => row.employee_id === user.employeeId);
  }

  res.json({ applications: rows });
});

app.post('/api/leave-applications', requireAuth, (req, res) => {
  const user = getCurrentUser(req);
  const { leaveTypeId, startDate, endDate, reason, contactAddress, contactPhone, handoverEmployee, employeeComments } = req.body;

  if (!leaveTypeId || !startDate || !endDate || !reason) {
    return res.status(400).json({ message: 'Please complete all required leave fields.' });
  }

  const employee = db.prepare('SELECT * FROM employees WHERE employee_id = ?').get(user.employeeId);
  const balance = db.prepare('SELECT * FROM leave_balances WHERE employee_id = ?').get(user.employeeId);
  const leaveType = db.prepare('SELECT * FROM leave_types WHERE id = ?').get(leaveTypeId);

  if (!leaveType) {
    return res.status(400).json({ message: 'Leave type not found.' });
  }

  const start = new Date(startDate);
  const end = new Date(endDate);
  if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime()) || end < start) {
    return res.status(400).json({ message: 'Start date must be before end date.' });
  }

  const daysDiff = Math.max(0, Math.ceil((end - start) / (1000 * 60 * 60 * 24)) + 1);

  if (balance && balance.remaining_balance < daysDiff && leaveType.paid === 1) {
    return res.status(400).json({ message: 'Your leave balance is insufficient for this request.' });
  }

  const applicationNumber = `L${Date.now()}-${Math.random().toString(36).slice(2, 8).toUpperCase()}`;
  const insert = db.prepare(`
    INSERT INTO leave_applications (
      application_number, employee_id, leave_type_id, start_date, end_date, total_days,
      chargeable_days, reason, contact_address, contact_phone, handover_employee,
      employee_comments, status, current_stage, workflow, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Submitted', 'Submitted', 'Draft->Submitted->HR Review->Management Approval->Approved', ?, ?)
  `);

  insert.run(
    applicationNumber,
    user.employeeId,
    leaveTypeId,
    startDate,
    endDate,
    daysDiff,
    daysDiff,
    reason,
    contactAddress || employee.address,
    contactPhone || employee.phone,
    handoverEmployee || '',
    employeeComments || '',
    new Date().toISOString(),
    new Date().toISOString()
  );

  const application = db.prepare('SELECT * FROM leave_applications WHERE application_number = ?').get(applicationNumber);
  db.prepare('INSERT INTO notifications (recipient_employee_id, recipient_role, title, message, is_read, created_at) VALUES (?, ?, ?, ?, 0, ?)')
    .run('MAMGH-HR-001', 'hr_manager', 'New leave application', `${employee.full_name} submitted a new leave request (${applicationNumber}).`, new Date().toISOString());

  db.prepare('INSERT INTO audit_logs (user_name, action, module, record_id, old_value, new_value, ip_address, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
    .run(employee.full_name, 'leave_submission', 'leave_applications', applicationNumber, '{}', JSON.stringify({ status: 'Submitted' }), req.ip || 'unknown', new Date().toISOString());

  res.status(201).json({ message: 'Leave application submitted successfully.', application });
});

app.post('/api/leave-applications/:id/decision', requireAuth, (req, res) => {
  const appId = Number(req.params.id);
  const { action, comment } = req.body;
  const user = getCurrentUser(req);
  const application = db.prepare('SELECT * FROM leave_applications WHERE id = ?').get(appId);

  if (!application) {
    return res.status(404).json({ message: 'Leave application not found.' });
  }

  const validActions = ['HR Review', 'Management Approval', 'Approved', 'Rejected', 'Returned for Correction', 'Cancelled'];
  if (!validActions.includes(action)) {
    return res.status(400).json({ message: 'Invalid action.' });
  }

  const statusMap = {
    'HR Review': 'HR Review',
    'Management Approval': 'Management Approval',
    Approved: 'Approved',
    Rejected: 'Rejected',
    'Returned for Correction': 'Returned for Correction',
    Cancelled: 'Cancelled'
  };

  db.prepare('UPDATE leave_applications SET status = ?, current_stage = ?, updated_at = ? WHERE id = ?').run(statusMap[action], statusMap[action], new Date().toISOString(), appId);
  db.prepare('INSERT INTO leave_approvals (application_id, approver_user, approver_role, action, comment, created_at) VALUES (?, ?, ?, ?, ?, ?)')
    .run(appId, user.employeeId, user.role, action, comment || '', new Date().toISOString());

  if (action === 'Approved') {
    const leaveBalance = db.prepare('SELECT * FROM leave_balances WHERE employee_id = ?').get(application.employee_id);
    if (leaveBalance) {
      const newRemaining = Number(leaveBalance.remaining_balance || 0) - Number(application.chargeable_days || 0);
      db.prepare('UPDATE leave_balances SET leave_pending = 0, leave_taken = leave_taken + ?, remaining_balance = ?, updated_at = ? WHERE employee_id = ?').run(
        application.chargeable_days || 0,
        newRemaining,
        new Date().toISOString(),
        application.employee_id
      );
    }
  }

  db.prepare('INSERT INTO notifications (recipient_employee_id, recipient_role, title, message, is_read, created_at) VALUES (?, ?, ?, ?, 0, ?)')
    .run(application.employee_id, 'employee', 'Leave status update', `Your application ${application.application_number} was ${action.toLowerCase()}.`, new Date().toISOString());

  res.json({ message: `Application ${action.toLowerCase()} successfully.` });
});

app.get('/api/reports', requireAuth, (req, res) => {
  const summary = {
    employees: db.prepare('SELECT COUNT(*) as count FROM employees WHERE active = 1').get().count,
    leaveApplications: db.prepare('SELECT COUNT(*) as count FROM leave_applications').get().count,
    pending: db.prepare('SELECT COUNT(*) as count FROM leave_applications WHERE status IN (\'Submitted\',\'HR Review\',\'Management Approval\')').get().count,
    approved: db.prepare('SELECT COUNT(*) as count FROM leave_applications WHERE status = \'Approved\'').get().count,
    rejected: db.prepare('SELECT COUNT(*) as count FROM leave_applications WHERE status = \'Rejected\'').get().count
  };

  const recent = db.prepare('SELECT l.*, e.full_name FROM leave_applications l LEFT JOIN employees e ON e.employee_id = l.employee_id ORDER BY l.created_at DESC LIMIT 10').all();
  res.json({ summary, recent });
});

app.get('/api/reports/export', requireAuth, (req, res) => {
  const rows = db.prepare(`
    SELECT l.application_number, e.employee_id, e.full_name, t.name as leave_type_name, l.start_date, l.end_date, l.total_days, l.status
    FROM leave_applications l
    LEFT JOIN employees e ON e.employee_id = l.employee_id
    LEFT JOIN leave_types t ON t.id = l.leave_type_id
    ORDER BY l.created_at DESC
  `).all();

  const header = ['application_number', 'employee_id', 'full_name', 'leave_type_name', 'start_date', 'end_date', 'total_days', 'status'];
  const csv = [header.join(',')].concat(rows.map((row) => header.map((key) => {
    const value = row[key] ?? '';
    return `"${String(value).replace(/"/g, '""')}"`;
  }).join(','))).join('\n');

  res.setHeader('Content-Type', 'text/csv');
  res.setHeader('Content-Disposition', 'attachment; filename="mamgh_leave_report.csv"');
  res.send(csv);
});

app.get('/api/settings', requireAuth, (req, res) => {
  const settings = db.prepare('SELECT key_name, key_value FROM system_settings ORDER BY key_name ASC').all();
  res.json({ settings: Object.fromEntries(settings.map((item) => [item.key_name, item.key_value])) });
});

app.get('/api/leave-balances', requireAuth, (req, res) => {
  const user = getCurrentUser(req);
  let rows = db.prepare(`
    SELECT b.*, e.full_name, e.employee_id, d.name as department_name
    FROM leave_balances b
    LEFT JOIN employees e ON e.employee_id = b.employee_id
    LEFT JOIN departments d ON d.id = e.department_id
    ORDER BY e.full_name ASC
  `).all();

  if (user.role === 'employee') {
    rows = rows.filter((row) => row.employee_id === user.employeeId);
  }

  res.json({ balances: rows });
});

app.get('/api/holidays', requireAuth, (req, res) => {
  const rows = db.prepare('SELECT * FROM holidays WHERE active = 1 ORDER BY date ASC').all();
  res.json({ holidays: rows });
});

app.get('/api/calendar', requireAuth, (req, res) => {
  const rows = db.prepare(`
    SELECT l.*, e.full_name, t.name as leave_type_name
    FROM leave_applications l
    LEFT JOIN employees e ON e.employee_id = l.employee_id
    LEFT JOIN leave_types t ON t.id = l.leave_type_id
    WHERE l.status IN ('Submitted', 'HR Review', 'Management Approval', 'Approved')
    ORDER BY l.start_date ASC
  `).all();

  res.json({ events: rows });
});

app.get('/api/audit-logs', requireAuth, (req, res) => {
  const user = getCurrentUser(req);
  if (user.role !== 'hr_manager' && user.role !== 'management') {
    return res.status(403).json({ message: 'Access denied.' });
  }

  const rows = db.prepare('SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 100').all();
  res.json({ logs: rows });
});

app.get('/api/leave-applications/:id', requireAuth, (req, res) => {
  const user = getCurrentUser(req);
  const application = db.prepare(`
    SELECT l.*, e.full_name, e.employee_id, t.name as leave_type_name, d.name as department_name, p.name as position_name
    FROM leave_applications l
    LEFT JOIN employees e ON e.employee_id = l.employee_id
    LEFT JOIN leave_types t ON t.id = l.leave_type_id
    LEFT JOIN departments d ON d.id = e.department_id
    LEFT JOIN positions p ON p.id = e.position_id
    WHERE l.id = ?
  `).get(Number(req.params.id));

  if (!application) {
    return res.status(404).json({ message: 'Application not found.' });
  }

  if (user.role === 'employee' && application.employee_id !== user.employeeId) {
    return res.status(403).json({ message: 'Access denied.' });
  }

  const approvals = db.prepare('SELECT * FROM leave_approvals WHERE application_id = ? ORDER BY created_at ASC').all(Number(req.params.id));
  res.json({ application, approvals });
});

app.post('/api/employees', requireAuth, requireRole(['hr_manager']), (req, res) => {
  const {
    employeeId,
    fullName,
    gender,
    dob,
    phone,
    email,
    departmentId,
    positionId,
    employmentType,
    dateJoined,
    employmentStatus,
    manager,
    leaveEntitlement,
    userRole,
    emergencyContact,
    notes
  } = req.body;

  if (!employeeId || !fullName || !departmentId || !positionId) {
    return res.status(400).json({ message: 'Employee ID, full name, department, and position are required.' });
  }

  const existing = db.prepare('SELECT id FROM employees WHERE employee_id = ?').get(employeeId);
  if (existing) {
    return res.status(409).json({ message: 'Employee ID already exists.' });
  }

  const insert = db.prepare(`
    INSERT INTO employees (
      employee_id, full_name, gender, dob, phone, email, address, department_id, position_id,
      employment_type, date_joined, employment_status, manager, leave_entitlement, user_role,
      emergency_contact, notes, active, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, '', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
  `);

  const now = new Date().toISOString();
  insert.run(
    employeeId,
    fullName,
    gender || 'Male',
    dob || '',
    phone || '',
    email || '',
    Number(departmentId),
    Number(positionId),
    employmentType || 'Full Time',
    dateJoined || now,
    employmentStatus || 'Active',
    manager || '',
    Number(leaveEntitlement || 0),
    userRole || 'employee',
    emergencyContact || '',
    notes || '',
    now,
    now
  );

  const employee = db.prepare('SELECT * FROM employees WHERE employee_id = ?').get(employeeId);
  db.prepare('INSERT INTO leave_balances (employee_id, opening_balance, annual_entitlement, carry_forward, leave_taken, leave_pending, adjustment, remaining_balance, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)')
    .run(employee.employee_id, 0, Number(leaveEntitlement || 0), 0, 0, 0, 0, Number(leaveEntitlement || 0), now);

  db.prepare('INSERT INTO users (employee_id, username, password_hash, role, is_active, created_at, updated_at) VALUES (?, ?, ?, ?, 1, ?, ?)')
    .run(employee.employee_id, employee.employee_id.toLowerCase(), bcrypt.hashSync('Admin@123', 10), userRole || 'employee', now, now);

  db.prepare('INSERT INTO audit_logs (user_name, action, module, record_id, old_value, new_value, ip_address, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
    .run('HR Manager', 'employee_create', 'employees', employee.employee_id, '{}', JSON.stringify({ status: 'created' }), req.ip || 'unknown', now);

  res.status(201).json({ message: 'Employee created successfully.', employee });
});

app.get('/api/notifications', requireAuth, (req, res) => {
  const user = getCurrentUser(req);
  const notifications = db.prepare('SELECT * FROM notifications WHERE recipient_employee_id = ? OR recipient_role = ? ORDER BY created_at DESC LIMIT 20').all(user.employeeId, user.role);
  res.json({ notifications });
});

// SPA fallback - serve index.html for non-API routes (React Router)
app.get('*', (_req, res) => {
  res.sendFile(path.join(distPath, 'index.html'));
});

app.listen(PORT, () => {
  const host = process.env.HOST || 'localhost';
  console.log(`\n🏥 MAMGH ELMS API Server`);
  console.log(`Environment: ${NODE_ENV}`);
  console.log(`Running on http://${host}:${PORT}`);
  console.log(`CORS Origin: ${corsOptions.origin === true ? 'Allow all' : corsOptions.origin}`);
  console.log(`Database: SQLite (mamgh.db)`);
  console.log('\n✓ Ready for connections\n');
});
