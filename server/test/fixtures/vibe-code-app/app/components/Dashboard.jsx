import React, { useState, useEffect } from 'react';

// Frontend secret exposed in client bundle (VITE_ variable)
const VITE_API_KEY = import.meta.env.VITE_STRIPE_SECRET_KEY || 'sk_live_abc123def456';

// Frontend secret exposed in client bundle (NEXT_PUBLIC_ variable)
const NEXT_PUBLIC_JWT_SECRET = process.env.NEXT_PUBLIC_JWT_SECRET || 'super-secret-jwt-key';

// Client-side-only auth decision - can be bypassed
export function AdminDashboard({ user }) {
  const [isAdmin, setIsAdmin] = useState(false);

  useEffect(() => {
    // Auth decision made purely on the client
    if (user && user.isAdmin) {
      setIsAdmin(true);
    }
  }, [user]);

  if (!isAdmin) {
    return <div>Access denied</div>;
  }

  return <div>Admin panel - sensitive data</div>;
}

// Client-side role check without server enforcement
export function UserProfile({ currentUser }) {
  const isAdmin = currentUser.role === 'admin';

  if (isAdmin) {
    return <div>Admin settings</div>;
  }

  return <div>User settings</div>;
}

export default AdminDashboard;
