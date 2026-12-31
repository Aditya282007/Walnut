const SessionHandler = require('./session');
const adminRouter = require('./admin');

const register = (app) => {
  const sessionHandler = new SessionHandler();
  const isLoggedIn = sessionHandler.isLoggedInMiddleware;

  app.get('/', sessionHandler.home);
  app.get('/dashboard', isLoggedIn, sessionHandler.dashboard);
  app.get('/allocations/:userId', isLoggedIn, sessionHandler.allocations);
  app.use('/admin', adminRouter);
};

module.exports = register;
