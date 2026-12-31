function SessionHandler() {
  this.isLoggedInMiddleware = (req, res, next) => {
    if (req.session.userId) return next();
    return res.redirect('/login');
  };

  this.home = (req, res) => res.render('home');

  this.dashboard = (req, res) => res.render('dashboard');

  this.allocations = (req, res) => {
    const { userId } = req.params;
    db.getAllocations(userId, (error, rows) => {
      if (error) return res.status(500).end();
      return res.json(rows);
    });
  };
}

module.exports = SessionHandler;
